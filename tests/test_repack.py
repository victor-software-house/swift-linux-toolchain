"""Unit tests for lossless modular Swift toolchain partitioning and invariants."""

from __future__ import annotations

import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import repack  # noqa: E402


def build_synthetic_tar(
    dest: Path,
    entries: list[tuple[str, bytes | None, str | None]],
    *,
    prefix: str = "swift-6.4.4-RELEASE-ubuntu26.04/",
) -> None:
    """Create a synthetic .tar.gz containing regular files, symlinks, and hardlinks."""
    with tarfile.open(dest, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        if prefix:
            root = tarfile.TarInfo(prefix.rstrip("/"))
            root.type = tarfile.DIRTYPE
            root.mode = 0o755
            tf.addfile(root)

        dirs_added: set[str] = set()
        for rel, data, link_target in entries:
            full = f"{prefix}{rel}"
            parts = full.split("/")
            for i in range(1, len(parts)):
                d = "/".join(parts[:i])
                if d not in dirs_added:
                    di = tarfile.TarInfo(d)
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    tf.addfile(di)
                    dirs_added.add(d)

            ti = tarfile.TarInfo(full)
            if data is not None:
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                ti.mode = 0o755 if "/bin/" in full else 0o644
                tf.addfile(ti, io.BytesIO(data))
            elif link_target is not None:
                if link_target.startswith("HARD:"):
                    ti.type = tarfile.LNKTYPE
                    ti.linkname = f"{prefix}{link_target[5:]}"
                else:
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = link_target
                tf.addfile(ti)


class RepackTests(unittest.TestCase):
    def test_official_urls_x86_64_and_aarch64(self) -> None:
        x64_url, x64_sig = repack.official_urls("6.4.4", "ubuntu26.04", "x86_64")
        self.assertEqual(
            x64_url,
            "https://download.swift.org/swift-6.4.4-release/ubuntu2604/swift-6.4.4-RELEASE/swift-6.4.4-RELEASE-ubuntu26.04.tar.gz",
        )
        self.assertEqual(x64_sig, f"{x64_url}.sig")

        arm_url, arm_sig = repack.official_urls("6.4.3", "ubuntu2604", "aarch64")
        self.assertEqual(
            arm_url,
            "https://download.swift.org/swift-6.4.3-release/ubuntu2604-aarch64/swift-6.4.3-RELEASE/swift-6.4.3-RELEASE-ubuntu26.04-aarch64.tar.gz",
        )
        self.assertEqual(arm_sig, f"{arm_url}.sig")

    def test_classify_covers_all_9_components_disjointly(self) -> None:
        cases = {
            "usr/bin/swift": "core",
            "usr/bin/swift-package": "core",
            "usr/bin/clang-21": "core",
            "usr/bin/lld": "core",
            "usr/lib/swift/linux/libswiftCore.so": "core",
            "usr/bin/swift-format": "format",
            "usr/bin/docc": "docc",
            "usr/share/docc/render/index.html": "docc",
            "usr/lib/swift_static/linux/libswiftCore.a": "static-stdlib",
            "usr/bin/wasmkit": "wasm",
            "usr/bin/clangd": "clangd",
            "usr/bin/sourcekit-lsp": "lsp",
            "usr/lib/libsourcekitdInProc.so": "lsp",
            "usr/lib/libsourcekitdInProc.so.21": "lsp",
            "usr/bin/lldb": "lldb",
            "usr/bin/lldb-dap": "lldb",
            "usr/bin/repl_swift": "lldb",
            "usr/lib/liblldb.so.21": "lldb",
            "usr/lib/swift/lldb/python/init.py": "lldb",
            "usr/include/lldb/API/SBDebugger.h": "lldb",
            "usr/local/lib/python3.12/os.py": "lldb",
            "usr/lib/python3.12/site.py": "lldb",
            "usr/lib/swift/embedded/x86_64-unknown-none-elf/libswiftCore.a": "embedded",
        }
        for path, expected in cases.items():
            self.assertEqual(repack.classify_member(path), expected, path)

    def test_lossless_partition_strips_prefix_and_orders_hardlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "swift.tar.gz"
            out = root / "out"
            entries: list[tuple[str, bytes | None, str | None]] = [
                ("usr/bin/clang-21", b"clang-elf", None),
                ("usr/bin/aaa-hardlink-clang", None, "HARD:usr/bin/clang-21"),
                ("usr/bin/clang", None, "clang-21"),
                ("usr/bin/swift-format", b"fmt-elf", None),
                ("usr/bin/docc", b"docc-elf", None),
                ("usr/share/docc/render/app.js", b"console.log(1)", None),
                ("usr/lib/swift_static/linux/libswiftCore.a", b"static-lib", None),
                ("usr/bin/wasmkit", b"wasm-elf", None),
                ("usr/bin/clangd", b"clangd-elf", None),
                ("usr/bin/sourcekit-lsp", b"lsp-elf", None),
                ("usr/lib/libsourcekitdInProc.so", b"so-elf", None),
                ("usr/bin/lldb", b"lldb-elf", None),
                ("usr/lib/swift/embedded/lib.a", b"emb-lib", None),
            ]
            build_synthetic_tar(src, entries)
            manifest = repack.repack_tarball(
                input_tar=src,
                output_dir=out,
                version="6.4.4",
                distro="ubuntu26.04",
                arch="x86_64",
                zstd_level=3,
                max_asset_bytes=10_000_000,
                gpg_fingerprint="52BB7E3DE28A71BE22EC05FFEF80A866B47A981F",
            )

            self.assertEqual(manifest["totals"]["non_dir_members"], len(entries))
            sum_files = sum(int(v["files"]) for v in manifest["components"].values())
            self.assertEqual(sum_files, len(entries))

            sha_file = out / "swift-6.4.4-ubuntu26.04-x86_64.sha256sums"
            lines = sha_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), len(repack.COMPONENTS))

            # Verify prefix stripped and hardlink emitted after target in core archive.
            core_zst = out / "swift-6.4.4-ubuntu26.04-x86_64-core.tar.zst"
            import subprocess

            core_tar = root / "core.tar"
            subprocess.run(["zstd", "-dc", str(core_zst), "-o", str(core_tar)], check=True)
            with tarfile.open(core_tar, "r:") as cf:
                names = [m.name for m in cf.getmembers()]
                self.assertTrue(all(not n.startswith("swift-6.4.4-RELEASE") for n in names))
                self.assertLess(names.index("usr/bin/clang-21"), names.index("usr/bin/aaa-hardlink-clang"))
                hl = cf.getmember("usr/bin/aaa-hardlink-clang")
                self.assertTrue(hl.islnk())
                self.assertEqual(hl.linkname, "usr/bin/clang-21")

            manifest_file = out / "swift-6.4.4-ubuntu26.04-x86_64.manifest.json"
            parsed = json.loads(manifest_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["schema_version"], 1)

    def test_rejects_cross_component_hardlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "bad.tar.gz"
            build_synthetic_tar(
                src,
                [
                    ("usr/bin/clang-21", b"clang", None),
                    ("usr/bin/clangd", None, "HARD:usr/bin/clang-21"),
                ],
            )
            with self.assertRaisesRegex(RuntimeError, "Cross-component hardlink"):
                repack.repack_tarball(
                    input_tar=src,
                    output_dir=root / "out",
                    version="6.4.4",
                    distro="ubuntu26.04",
                    arch="x86_64",
                )

    def test_rejects_cross_component_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "bad-sym.tar.gz"
            build_synthetic_tar(
                src,
                [
                    ("usr/bin/swift", b"swift", None),
                    ("usr/bin/swift-format", None, "swift"),
                ],
            )
            with self.assertRaisesRegex(RuntimeError, "Cross-component symlink"):
                repack.repack_tarball(
                    input_tar=src,
                    output_dir=root / "out",
                    version="6.4.4",
                    distro="ubuntu26.04",
                    arch="x86_64",
                )

    def test_rejects_asset_above_edge_cache_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "big.tar.gz"
            build_synthetic_tar(src, [("usr/bin/swift", b"x" * 2048, None)])
            with self.assertRaisesRegex(RuntimeError, "limit"):
                repack.repack_tarball(
                    input_tar=src,
                    output_dir=root / "out",
                    version="6.4.4",
                    distro="ubuntu26.04",
                    arch="x86_64",
                    max_asset_bytes=10,
                )


if __name__ == "__main__":
    unittest.main()
