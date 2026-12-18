#!/usr/bin/env python3
"""Download, PGP-verify, and losslessly split an official Swift Linux tarball into modular zstd archives."""

from __future__ import annotations

import argparse
import copy
import fnmatch
import gzip
import hashlib
import json
import os
import posixpath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

COMPONENTS: tuple[str, ...] = (
    "core",
    "format",
    "docc",
    "static-stdlib",
    "wasm",
    "clangd",
    "lsp",
    "lldb",
    "embedded",
)

SWIFT_KEYS_URL = "https://www.swift.org/keys/all-keys.asc"
DEFAULT_MAX_ASSET_BYTES = 512_000_000
DEFAULT_ZSTD_LEVEL = 9


def official_urls(version: str, distro: str, arch: str) -> tuple[str, str]:
    """Return official (tarball_url, sig_url) on download.swift.org."""
    if arch == "x86_64":
        arch_suffix = ""
    elif arch == "aarch64":
        arch_suffix = "-aarch64"
    else:
        raise ValueError(f"Unsupported architecture: {arch}")

    distro_dot = distro
    if distro.startswith("ubuntu") and "." not in distro:
        digits = distro[len("ubuntu") :]
        if len(digits) == 4 and digits.isdigit():
            distro_dot = f"ubuntu{digits[:2]}.{digits[2:]}"

    tag = f"swift-{version}-RELEASE"
    distro_slug = f"{distro_dot.replace('.', '')}{arch_suffix}"
    filename = f"{tag}-{distro_dot}{arch_suffix}.tar.gz"
    base = f"https://download.swift.org/swift-{version}-release/{distro_slug}/{tag}/{filename}"
    return base, f"{base}.sig"


def fetch_url(url: str, dest: Path) -> None:
    """Stream URL to dest in chunks, decoding Content-Encoding: gzip when present."""
    req = urllib.request.Request(url, headers={"Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=300) as resp, dest.open("wb") as out:
        if resp.headers.get("Content-Encoding", "").lower() == "gzip":
            with gzip.GzipFile(fileobj=resp) as gz:
                shutil.copyfileobj(gz, out, length=1024 * 1024)
        else:
            shutil.copyfileobj(resp, out, length=1024 * 1024)


def load_allowed_fingerprints(path: Path) -> set[str]:
    fps: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip().upper().replace(" ", "")
        if line:
            if len(line) != 40 or any(c not in "0123456789ABCDEF" for c in line):
                raise ValueError(f"Invalid OpenPGP fingerprint in {path}: {raw!r}")
            fps.add(line)
    if not fps:
        raise ValueError(f"No allowed fingerprints configured in {path}")
    return fps


def verify_pgp_signature(
    tarball: Path,
    sig_file: Path,
    allowed_fingerprints: set[str],
    keys_asc: Path | None = None,
) -> str:
    """Verify tarball + sig_file using GPG and require VALIDSIG matching allowed_fingerprints."""
    with tempfile.TemporaryDirectory(prefix="swift-gpg-") as gpghome:
        os.chmod(gpghome, 0o700)
        key_path = keys_asc
        if key_path is None:
            key_path = Path(gpghome) / "all-keys.asc"
            fetch_url(SWIFT_KEYS_URL, key_path)

        env = dict(os.environ, GNUPGHOME=gpghome)
        subprocess.run(["gpg", "--batch", "--quiet", "--import", str(key_path)], env=env, check=True)
        res = subprocess.run(
            ["gpg", "--batch", "--status-fd", "1", "--verify", str(sig_file), str(tarball)],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"GPG verification failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}")

        validsig_fps: list[str] = []
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 12 and parts[0] == "[GNUPG:]" and parts[1] == "VALIDSIG":
                # Field 12 (index 11) is the primary key fingerprint; field 3 (index 2) is signing sub/primary key.
                validsig_fps.append(parts[11].upper())
                validsig_fps.append(parts[2].upper())

        matched = [fp for fp in validsig_fps if fp in allowed_fingerprints]
        if not matched:
            raise RuntimeError(
                f"PGP signature valid but key fingerprint {validsig_fps!r} not in allowlist {sorted(allowed_fingerprints)!r}"
            )
        return matched[0]


def normalize_rel(raw_name: str, top_prefix: str) -> str:
    """Strip leading ./ and top-level release prefix from a tarball member name or linkname."""
    path = raw_name
    while path.startswith("./"):
        path = path[2:]
    if path in {"", "."}:
        return ""
    if top_prefix and path == top_prefix.rstrip("/"):
        return ""
    if top_prefix and path.startswith(top_prefix):
        path = path[len(top_prefix) :]
    return posixpath.normpath(path).rstrip("/") if path != "/" else ""


def detect_top_prefix(members: list[tarfile.TarInfo]) -> str:
    """Detect common single leading folder in official Swift toolchains (e.g. swift-6.4.4-RELEASE-ubuntu26.04/)."""
    roots: set[str] = set()
    for m in members:
        p = m.name
        while p.startswith("./"):
            p = p[2:]
        p = p.strip("/")
        if not p or p == ".":
            continue
        roots.add(p.split("/", 1)[0])
    if len(roots) == 1:
        root = next(iter(roots))
        if root.startswith("swift-"):
            return f"{root}/"
    return ""


def classify_member(rel: str) -> str:
    """Classify a normalized relative path into one of the 9 upstream-aligned components."""
    if not rel or rel == ".":
        return "core"

    # Order matters: more specific paths first. Notice every path is strictly disjoint.
    if rel == "usr/lib/swift/embedded" or rel.startswith("usr/lib/swift/embedded/"):
        return "embedded"
    if rel == "usr/lib/swift_static" or rel.startswith("usr/lib/swift_static/"):
        return "static-stdlib"
    if rel in {"usr/bin/docc", "usr/share/docc"} or rel.startswith("usr/share/docc/"):
        return "docc"
    if rel == "usr/bin/swift-format":
        return "format"
    if rel == "usr/bin/wasmkit":
        return "wasm"
    if rel == "usr/bin/clangd":
        return "clangd"
    if rel == "usr/bin/sourcekit-lsp" or rel == "usr/lib/libsourcekitdInProc.so" or rel.startswith(
        "usr/lib/libsourcekitdInProc.so."
    ):
        return "lsp"

    parts = rel.split("/")
    if (
        rel in {"usr/bin/lldb", "usr/bin/lldb-argdumper", "usr/bin/lldb-dap", "usr/bin/lldb-server", "usr/bin/repl_swift"}
        or rel == "usr/lib/swift/lldb"
        or rel.startswith("usr/lib/swift/lldb/")
        or rel == "usr/include/lldb"
        or rel.startswith("usr/include/lldb/")
        or fnmatch.fnmatch(rel, "usr/lib/liblldb*.so*")
        or (len(parts) >= 4 and parts[:3] == ["usr", "local", "lib"] and parts[3].startswith("python"))
        or (len(parts) >= 3 and parts[:2] == ["usr", "lib"] and parts[2].startswith("python"))
    ):
        return "lldb"

    return "core"


def parent_dirs(rel: str) -> list[str]:
    """Return ancestor directory paths from shallowest to deepest."""
    parts = rel.split("/")
    out: list[str] = []
    for i in range(1, len(parts)):
        out.append("/".join(parts[:i]))
    return out


def copy_tarinfo(src: tarfile.TarInfo) -> tarfile.TarInfo:
    """Create a shallow TarInfo clone with an independent pax_headers mapping."""
    ti = copy.copy(src)
    ti.pax_headers = dict(src.pax_headers)
    return ti


def repack_tarball(
    *,
    input_tar: Path,
    output_dir: Path,
    version: str,
    distro: str,
    arch: str,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
    max_asset_bytes: int = DEFAULT_MAX_ASSET_BYTES,
    gpg_fingerprint: str | None = None,
    source_url: str | None = None,
) -> dict[str, object]:
    """Partition input_tar losslessly into 9 deterministic .tar.zst components and verify invariants."""
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = f"swift-{version}-{distro}-{arch}"

    # 1. Decompress large .gz inputs once via native gzip so random payload reads hit raw disk offsets quickly.
    source_tar = input_tar
    tmp_uncompressed: Path | None = None
    if input_tar.suffix == ".gz" and input_tar.stat().st_size > 10 * 1024 * 1024 and shutil.which("gzip"):
        with tempfile.NamedTemporaryFile(dir=output_dir, prefix=".upstream-", suffix=".tar", delete=False) as tf:
            tmp_uncompressed = Path(tf.name)
        with tmp_uncompressed.open("wb") as out_fh:
            subprocess.run(["gzip", "-dc", str(input_tar)], stdout=out_fh, check=True)
        source_tar = tmp_uncompressed

    # 2. Read upstream tarball header index first to detect prefix and dir metadata
    dir_metadata: dict[str, tarfile.TarInfo] = {}
    non_dir_total = 0
    raw_bytes_total = 0
    component_non_dir: dict[str, list[tuple[str, tarfile.TarInfo]]] = {c: [] for c in COMPONENTS}
    rel_to_component: dict[str, str] = {}
    hardlinks: list[tuple[str, str, str]] = []
    symlinks: list[tuple[str, str, str]] = []

    try:
        with tarfile.open(source_tar, "r:*") as src:
            members = src.getmembers()
            top_prefix = detect_top_prefix(members)

            for m in members:
                rel = normalize_rel(m.name, top_prefix)
                if not rel or rel == ".":
                    continue

                if m.isdir():
                    dir_metadata[rel] = m
                    continue

                comp = classify_member(rel)
                if rel in rel_to_component:
                    raise RuntimeError(f"Duplicate tarball path after normalization: {rel}")
                rel_to_component[rel] = comp
                non_dir_total += 1
                if m.isreg():
                    raw_bytes_total += m.size

                info = copy_tarinfo(m)
                info.name = rel
                info.uname = "root"
                info.gname = "root"
                info.uid = 0
                info.gid = 0
                if m.islnk():
                    link_rel = normalize_rel(m.linkname, top_prefix)
                    info.linkname = link_rel
                    hardlinks.append((comp, rel, link_rel))
                elif m.issym():
                    symlinks.append((comp, rel, m.linkname))

                component_non_dir[comp].append((m.name, info))

            # 2. Enforce zero cross-component hardlinks and symlinks
            for comp, rel, link_rel in hardlinks:
                target_comp = rel_to_component.get(link_rel)
                if target_comp != comp:
                    raise RuntimeError(
                        f"Cross-component hardlink blocked: {rel} ({comp}) -> {link_rel} ({target_comp})"
                    )

            for comp, rel, tgt in symlinks:
                if tgt.startswith("/"):
                    continue
                tgt_rel = posixpath.normpath(posixpath.join(posixpath.dirname(rel), tgt))
                if tgt_rel.startswith(".."):
                    raise RuntimeError(f"Escaping relative symlink blocked: {rel} ({comp}) -> {tgt}")
                if tgt_rel in rel_to_component and rel_to_component[tgt_rel] != comp:
                    raise RuntimeError(
                        f"Cross-component symlink blocked: {rel} ({comp}) -> {tgt_rel} ({rel_to_component[tgt_rel]})"
                    )

            # 3. Materialize deterministic PAX tar -> zstd per component
            partition_sum_non_dir = 0
            partition_sum_raw = 0
            manifest_components: dict[str, dict[str, object]] = {}
            sha_lines: list[str] = []

            # Build fast lookup from original name -> TarInfo for extracting file streams cleanly
            orig_by_name = {m.name: m for m in members if not m.isdir()}

            for comp in COMPONENTS:
                entries = component_non_dir[comp]
                needed_dirs: dict[str, tarfile.TarInfo] = {}
                for _, info in entries:
                    for d in parent_dirs(info.name):
                        if d in needed_dirs:
                            continue
                        if d in dir_metadata:
                            dinfo = copy_tarinfo(dir_metadata[d])
                            dinfo.name = d
                        else:
                            dinfo = tarfile.TarInfo(d)
                            dinfo.type = tarfile.DIRTYPE
                            dinfo.mode = 0o755
                            dinfo.mtime = info.mtime
                        dinfo.uname = "root"
                        dinfo.gname = "root"
                        dinfo.uid = 0
                        dinfo.gid = 0
                        needed_dirs[d] = dinfo

                # Sort order: directories first (by path), then non-hardlinks, then hardlinks (guaranteeing target precedes link).
                sorted_dirs = sorted(needed_dirs.items(), key=lambda kv: kv[0])
                non_links = sorted((x for x in entries if not x[1].islnk()), key=lambda kv: kv[1].name)
                links = sorted((x for x in entries if x[1].islnk()), key=lambda kv: kv[1].name)

                comp_raw_bytes = 0
                comp_tar_name = f"{stem}-{comp}.tar.zst"
                comp_out_path = output_dir / comp_tar_name

                with tempfile.NamedTemporaryFile(dir=output_dir, prefix=f".{comp}-", suffix=".tar", delete=False) as tmp_tar:
                    tmp_tar_path = Path(tmp_tar.name)

                try:
                    with tarfile.open(tmp_tar_path, "w:", format=tarfile.PAX_FORMAT) as dst:
                        for _, dinfo in sorted_dirs:
                            dst.addfile(dinfo)
                        for orig_name, info in non_links + links:
                            if info.isreg():
                                comp_raw_bytes += info.size
                                fobj = src.extractfile(orig_by_name[orig_name])
                                if fobj is None:
                                    raise RuntimeError(f"Failed to read payload for {orig_name}")
                                with fobj:
                                    dst.addfile(info, fobj)
                            else:
                                dst.addfile(info)

                    subprocess.run(
                        ["zstd", f"-{zstd_level}", "-T0", "-qq", "--force", "-o", str(comp_out_path), str(tmp_tar_path)],
                        check=True,
                    )
                finally:
                    tmp_tar_path.unlink(missing_ok=True)

                zst_bytes = comp_out_path.stat().st_size
                if zst_bytes >= max_asset_bytes:
                    raise RuntimeError(
                        f"Component {comp} asset {comp_tar_name} is {zst_bytes} bytes (>= {max_asset_bytes} limit)"
                    )

                digest = sha256_file(comp_out_path)
                sha_lines.append(f"{digest}  {comp_tar_name}")
                partition_sum_non_dir += len(entries)
                partition_sum_raw += comp_raw_bytes
                manifest_components[comp] = {
                    "file": comp_tar_name,
                    "sha256": digest,
                    "compressed_bytes": zst_bytes,
                    "raw_bytes": comp_raw_bytes,
                    "files": len(entries),
                    "dirs": len(sorted_dirs),
                }

            if partition_sum_non_dir != non_dir_total or partition_sum_raw != raw_bytes_total:
                raise RuntimeError(
                    f"Lossless check failed: non_dir {partition_sum_non_dir} != {non_dir_total} or raw {partition_sum_raw} != {raw_bytes_total}"
                )
    finally:
        if tmp_uncompressed is not None:
            tmp_uncompressed.unlink(missing_ok=True)

    sha_path = output_dir / f"{stem}.sha256sums"
    sha_path.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    manifest: dict[str, object] = {
        "schema_version": 1,
        "swift_version": version,
        "distro": distro,
        "arch": arch,
        "zstd_level": zstd_level,
        "max_asset_bytes": max_asset_bytes,
        "upstream_url": source_url,
        "pgp_fingerprint": gpg_fingerprint,
        "totals": {
            "non_dir_members": non_dir_total,
            "raw_bytes": raw_bytes_total,
            "compressed_bytes": sum(int(v["compressed_bytes"]) for v in manifest_components.values()),
        },
        "components": manifest_components,
    }
    manifest_path = output_dir / f"{stem}.manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", required=True, help="Swift version (e.g. 6.4.4)")
    p.add_argument("--distro", default="ubuntu26.04", help="Distro identifier (e.g. ubuntu26.04)")
    p.add_argument("--arch", choices=("x86_64", "aarch64"), required=True, help="Target architecture")
    p.add_argument("--output-dir", type=Path, required=True, help="Directory to write modular assets")
    p.add_argument("--input-tarball", type=Path, help="Use a pre-downloaded local tarball instead of downloading")
    p.add_argument("--sig-file", type=Path, help="Path to detached .sig for --input-tarball")
    p.add_argument("--skip-pgp", action="store_true", help="Skip PGP verification (intended ONLY for synthetic unit tests)")
    p.add_argument(
        "--allowed-fingerprints",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "keys" / "allowed-fingerprints.txt",
        help="File containing allowlisted 40-char OpenPGP fingerprints",
    )
    p.add_argument("--keys-asc", type=Path, help="Optional local keyring .asc file (defaults to swift.org)")
    p.add_argument("--zstd-level", type=int, default=DEFAULT_ZSTD_LEVEL, help="zstd compression level (default: 9)")
    p.add_argument(
        "--max-asset-bytes",
        type=int,
        default=DEFAULT_MAX_ASSET_BYTES,
        help="Maximum allowed compressed asset size in bytes (default: 512000000)",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if shutil.which("zstd") is None:
        raise RuntimeError("zstd is required on PATH")

    with tempfile.TemporaryDirectory(prefix="swift-repack-") as tmp:
        tmp_dir = Path(tmp)
        url: str | None = None
        if args.input_tarball is not None:
            tarball = args.input_tarball
            sig = args.sig_file
        else:
            url, sig_url = official_urls(args.version, args.distro, args.arch)
            tarball = tmp_dir / f"swift-{args.version}-{args.arch}.tar.gz"
            sig = tmp_dir / f"swift-{args.version}-{args.arch}.tar.gz.sig"
            print(f"Downloading {url}", flush=True)
            fetch_url(url, tarball)
            print(f"Downloading {sig_url}", flush=True)
            fetch_url(sig_url, sig)

        fp: str | None = None
        if not args.skip_pgp:
            if sig is None or not sig.is_file():
                raise RuntimeError("Detached .sig file is required unless --skip-pgp is passed")
            allowed = load_allowed_fingerprints(args.allowed_fingerprints)
            fp = verify_pgp_signature(tarball, sig, allowed, keys_asc=args.keys_asc)
            print(f"Verified OpenPGP signature with key {fp}", flush=True)

        manifest = repack_tarball(
            input_tar=tarball,
            output_dir=args.output_dir,
            version=args.version,
            distro=args.distro,
            arch=args.arch,
            zstd_level=args.zstd_level,
            max_asset_bytes=args.max_asset_bytes,
            gpg_fingerprint=fp,
            source_url=url,
        )
        print(json.dumps(manifest["totals"], indent=2), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
