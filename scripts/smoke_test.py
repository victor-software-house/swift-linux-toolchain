#!/usr/bin/env python3
"""Verify modular Swift Linux toolchain archives (checksums, extraction, ldd/ELF arch, and 9-layer smoke tests)."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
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


def run_cmd(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        cmd,
        env=env,
        cwd=str(cwd) if cwd else None,
        check=False,
        text=True,
        capture_output=True,
    )
    if check and res.returncode != 0:
        print(f"Command failed (exit {res.returncode}): {cmd}", file=sys.stderr, flush=True)
        if res.stdout:
            print(f"--- stdout ---\n{res.stdout}", file=sys.stderr, flush=True)
        if res.stderr:
            print(f"--- stderr ---\n{res.stderr}", file=sys.stderr, flush=True)
        res.check_returncode()
    return res


def extract_component(archive: Path, prefix: Path) -> None:
    prefix.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["tar", "--zstd", "-xf", str(archive), "-C", str(prefix)],
        check=True,
    )


def find_elf_files(root: Path, paths_filter: list[Path] | None = None) -> list[Path]:
    targets = paths_filter if paths_filter is not None else [root]
    out: list[Path] = []
    for base in targets:
        if not base.exists():
            continue
        if base.is_file() and not base.is_symlink():
            if is_elf(base):
                out.append(base)
            continue
        for dirpath, _, filenames in os.walk(base):
            for name in filenames:
                p = Path(dirpath) / name
                if p.is_symlink() or not p.is_file():
                    continue
                if is_elf(p):
                    out.append(p)
    return out


def is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def audit_ldd(elfs: list[Path], env: dict[str, str], label: str, prefix: Path) -> None:
    plugin_roots = (prefix / "usr/lib/swift/host", prefix / "usr/lib/swift/lldb")
    provided_libs = {p.name for p in (prefix / "usr/lib").rglob("*.so*")}
    missing: list[tuple[str, str]] = []
    checked = 0
    for elf in elfs:
        res = run_cmd(["ldd", str(elf)], env=env, check=False)
        if res.returncode != 0 and "not a dynamic executable" in (res.stderr + res.stdout):
            continue
        checked += 1
        is_dlopen_plugin = any(elf.is_relative_to(root) for root in plugin_roots)
        for line in res.stdout.splitlines():
            if "not found" not in line:
                continue
            soname = line.strip().split("=>", 1)[0].strip()
            if is_dlopen_plugin and soname in provided_libs:
                continue
            missing.append((str(elf), line.strip()))
    assert not missing, f"ELF ldd audit failed for {label}: {missing[:10]}"
    print(f"ELF ldd audit [{label}]: checked {checked} dynamic binaries/libs -> 0 missing libs", flush=True)


def audit_elf_arch(elfs: list[Path], arch: str, label: str) -> None:
    expected_machine = "X86-64" if arch == "x86_64" else "AArch64"
    checked = 0
    for elf in elfs[:50]:
        out = run_cmd(["readelf", "-h", str(elf)]).stdout
        assert expected_machine in out, f"{label}: {elf} expected ELF machine {expected_machine}, got:\n{out}"
        checked += 1
    print(f"ELF arch audit [{label}]: verified {checked} ELFs match {expected_machine}", flush=True)


def verify_checksums(artifacts_dir: Path, stem: str) -> None:
    sha_file = artifacts_dir / f"{stem}.sha256sums"
    assert sha_file.is_file(), f"Missing {sha_file}"
    subprocess.run(["sha256sum", "-c", sha_file.name], cwd=str(artifacts_dir), check=True)
    print(f"SHA-256 verified all components from {sha_file.name}", flush=True)


def smoke_core(prefix: Path, env: dict[str, str], expected_version: str, scratch: Path) -> Path:
    ver_out = run_cmd(["swift", "--version"], env=env).stdout.splitlines()[0]
    assert f"Swift version {expected_version}" in ver_out, f"Unexpected swift --version: {ver_out}"
    print(f"[core] swift --version -> {ver_out}", flush=True)

    # Confirm optional tools are absent before overlays are applied.
    for absent in ["swift-format", "docc", "wasmkit", "clangd", "sourcekit-lsp", "lldb"]:
        assert not (prefix / "usr/bin" / absent).exists(), f"Unexpected tool in core: {absent}"

    pkg = scratch / "smoke-pkg"
    (pkg / "Sources/CSmoke/include").mkdir(parents=True)
    (pkg / "Sources/SmokeLib").mkdir(parents=True)
    (pkg / "Sources/SmokeCLI").mkdir(parents=True)
    (pkg / "Tests/SmokeTests").mkdir(parents=True)

    (pkg / "Package.swift").write_text(
        """// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "SmokePkg",
    products: [
        .library(name: "SmokeLib", targets: ["SmokeLib"]),
        .executable(name: "smoke-cli", targets: ["smoke-cli"]),
    ],
    targets: [
        .target(name: "CSmoke"),
        .target(name: "SmokeLib", dependencies: ["CSmoke"]),
        .executableTarget(name: "smoke-cli", dependencies: ["SmokeLib"], path: "Sources/SmokeCLI"),
        .testTarget(name: "SmokeTests", dependencies: ["SmokeLib"]),
    ]
)
""",
        encoding="utf-8",
    )
    (pkg / "Sources/CSmoke/include/csmoke.h").write_text("int c_add(int a, int b);\n", encoding="utf-8")
    (pkg / "Sources/CSmoke/csmoke.c").write_text(
        '#include "csmoke.h"\nint c_add(int a, int b) { return a + b; }\n', encoding="utf-8"
    )
    (pkg / "Sources/SmokeLib/SmokeLib.swift").write_text(
        """import CSmoke

/// Adds two integers cleanly.
public func addInts(_ a: Int, _ b: Int) -> Int {
    Int(c_add(Int32(a), Int32(b)))
}
""",
        encoding="utf-8",
    )
    (pkg / "Sources/SmokeCLI/main.swift").write_text(
        'import SmokeLib\nprint("sum=\\(addInts(20, 22))")\n', encoding="utf-8"
    )
    (pkg / "Tests/SmokeTests/SmokeTests.swift").write_text(
        """import Testing
@testable import SmokeLib

@Test func additionWorks() {
    #expect(addInts(19, 23) == 42)
}
""",
        encoding="utf-8",
    )

    run_res = run_cmd(["swift", "run", "smoke-cli"], env=env, cwd=pkg)
    assert "sum=42" in run_res.stdout, f"Unexpected swift run output: {run_res.stdout}"
    print("[core] swift run (C interop + executable) OK", flush=True)

    run_cmd(["swift", "test"], env=env, cwd=pkg)
    print("[core] swift test (Swift Testing) OK", flush=True)

    sg_res = run_cmd(["swift", "package", "dump-symbol-graph"], env=env, cwd=pkg)
    sg_dir = next(
        (
            line.split("Files written to ", 1)[1].strip()
            for line in (sg_res.stdout + "\n" + sg_res.stderr).splitlines()
            if "Files written to " in line
        ),
        "",
    )
    assert sg_dir and (Path(sg_dir) / "SmokeLib.symbols.json").is_file(), f"Missing symbol graph: {sg_res.stdout}"
    print("[core] dump-symbol-graph OK", flush=True)

    run_cmd(["git", "init", "-q", "-b", "main"], env=env, cwd=pkg)
    run_cmd(["git", "add", "."], env=env, cwd=pkg)
    run_cmd(
        [
            "git",
            "-c",
            "user.name=smoke",
            "-c",
            "user.email=smoke@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ],
        env=env,
        cwd=pkg,
    )

    run_cmd(["swift", "package", "diagnose-api-breaking-changes", "HEAD"], env=env, cwd=pkg)
    print("[core] diagnose-api-breaking-changes OK", flush=True)

    run_cmd(["swift", "sdk", "list"], env=env, cwd=pkg)
    print("[core] swift sdk list OK", flush=True)
    return Path(sg_dir)


def run_layer_smoke(
    *,
    artifacts_dir: Path,
    version: str,
    distro: str,
    arch: str,
    skip_exec: bool,
) -> None:
    stem = f"swift-{version}-{distro}-{arch}"
    verify_checksums(artifacts_dir, stem)

    with tempfile.TemporaryDirectory(prefix="swift-smoke-") as tmp:
        tmp_path = Path(tmp)
        prefix = tmp_path / "toolchain"
        scratch = tmp_path / "scratch"
        scratch.mkdir()

        env = dict(os.environ)
        env["PATH"] = f"{prefix / 'usr/bin'}:{env.get('PATH', '')}"

        # Layer 1: core
        core_arc = artifacts_dir / f"{stem}-core.tar.zst"
        extract_component(core_arc, prefix)
        core_elfs = find_elf_files(prefix, [prefix / "usr/bin", prefix / "usr/lib"])
        audit_elf_arch(core_elfs, arch, "core")
        sg_dir: Path | None = None
        if not skip_exec:
            audit_ldd(core_elfs, env, "core", prefix)
            sg_dir = smoke_core(prefix, env, version, scratch)

        pkg = scratch / "smoke-pkg"

        # Layer 2: +format
        extract_component(artifacts_dir / f"{stem}-format.tar.zst", prefix)
        fmt_bin = prefix / "usr/bin/swift-format"
        assert fmt_bin.is_file()
        if not skip_exec:
            audit_ldd([fmt_bin], env, "format", prefix)
            run_cmd(["swift", "format", "--in-place", "--recursive", str(pkg / "Sources")], env=env, cwd=pkg)
            run_cmd(["swift", "format", "lint", "--strict", "--recursive", str(pkg / "Sources")], env=env, cwd=pkg)
            print("[+format] swift format lint --strict OK", flush=True)

        # Layer 3: +docc
        extract_component(artifacts_dir / f"{stem}-docc.tar.zst", prefix)
        docc_bin = prefix / "usr/bin/docc"
        assert docc_bin.is_file()
        if not skip_exec:
            audit_ldd([docc_bin], env, "docc", prefix)
            assert sg_dir is not None and sg_dir.is_dir()
            lib_sg = scratch / "SmokeLib.symbolgraphs"
            lib_sg.mkdir(parents=True, exist_ok=True)
            for sym in [sg_dir / "SmokeLib.symbols.json", *sg_dir.glob("SmokeLib@*.symbols.json")]:
                if sym.is_file():
                    shutil.copy2(sym, lib_sg / sym.name)
            run_cmd(
                [
                    "docc",
                    "convert",
                    "--fallback-display-name",
                    "SmokeLib",
                    "--fallback-bundle-identifier",
                    "SmokeLib",
                    "--fallback-bundle-version",
                    "0",
                    "--additional-symbol-graph-dir",
                    str(lib_sg),
                    "--output-path",
                    str(scratch / "SmokeLib.doccarchive"),
                    "--warnings-as-errors",
                ],
                env=env,
                cwd=pkg,
            )
            print("[+docc] docc convert --warnings-as-errors OK", flush=True)

        # Layer 4: +static-stdlib
        extract_component(artifacts_dir / f"{stem}-static-stdlib.tar.zst", prefix)
        assert (prefix / "usr/lib/swift_static").is_dir()
        if not skip_exec:
            static_scratch = scratch / "static-build"
            run_cmd(
                ["swift", "build", "--scratch-path", str(static_scratch), "--static-swift-stdlib", "--product", "smoke-cli"],
                env=env,
                cwd=pkg,
            )
            bin_dir = Path(
                run_cmd(
                    ["swift", "build", "--scratch-path", str(static_scratch), "--static-swift-stdlib", "--show-bin-path"],
                    env=env,
                    cwd=pkg,
                )
                .stdout.strip()
                .splitlines()[-1]
            )
            ldd_out = run_cmd(["ldd", str(bin_dir / "smoke-cli")], env=env).stdout
            assert "libswiftCore.so" not in ldd_out, f"Expected static swift stdlib, got:\n{ldd_out}"
            print("[+static-stdlib] swift build --static-swift-stdlib OK (no libswiftCore.so)", flush=True)

        # Layer 5..9: wasm, clangd, lsp, lldb, embedded
        for comp, marker_rel, exec_cmd in [
            ("wasm", "usr/bin/wasmkit", ["wasmkit", "--version"]),
            ("clangd", "usr/bin/clangd", ["clangd", "--version"]),
            ("lsp", "usr/bin/sourcekit-lsp", ["sourcekit-lsp", "--help"]),
            ("lldb", "usr/bin/lldb", ["lldb", "--version"]),
        ]:
            extract_component(artifacts_dir / f"{stem}-{comp}.tar.zst", prefix)
            marker = prefix / marker_rel
            assert marker.exists(), f"Missing {marker}"
            elfs = [marker]
            if comp == "lsp":
                elfs.extend(sorted((prefix / "usr/lib").glob("libsourcekitdInProc.so*")))
            elif comp == "lldb":
                elfs.extend(sorted((prefix / "usr/bin").glob("lldb*")))
                elfs.extend(sorted((prefix / "usr/lib").glob("liblldb*.so*")))
            elfs = [p for p in elfs if not p.is_symlink() and is_elf(p)]
            audit_elf_arch(elfs, arch, comp)
            if not skip_exec:
                audit_ldd(elfs, env, comp, prefix)
                run_cmd(exec_cmd, env=env)
            print(f"[+{comp}] verified", flush=True)

        extract_component(artifacts_dir / f"{stem}-embedded.tar.zst", prefix)
        emb_files = [p for p in (prefix / "usr/lib/swift/embedded").rglob("*") if p.is_file()]
        assert emb_files, "Expected embedded Swift stdlib files"
        print(f"[+embedded] verified {len(emb_files)} files", flush=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--artifacts-dir", type=Path, required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--distro", default="ubuntu26.04")
    p.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    p.add_argument("--skip-exec", action="store_true", help="Verify checksums, extraction, and ELF arch only (for cross-arch builds)")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    run_layer_smoke(
        artifacts_dir=args.artifacts_dir,
        version=args.version,
        distro=args.distro,
        arch=args.arch,
        skip_exec=args.skip_exec,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
