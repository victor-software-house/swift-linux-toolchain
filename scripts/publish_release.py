#!/usr/bin/env python3
"""Verify staged modular Swift artifacts, render release notes, and publish a GitHub Release."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


def format_mib(num_bytes: int) -> str:
    return f"{num_bytes / (1024 * 1024):.1f} MiB"


def build_release_notes(version: str, distro: str, manifests: list[dict[str, object]]) -> str:
    lines = [
        f"# Swift {version} ({distro}) Modular Linux Toolchain",
        "",
        "Upstream-aligned, deterministically sorted `zstd -9` archives split losslessly from official Swift releases (`tar.gz` PGP-verified against `swift.org/keys/all-keys.asc`).",
        "",
        "Every component archive stays strictly under 512 MB and extracts cleanly into one shared prefix (`tar --zstd -xf <archive> -C <prefix>`).",
        "",
    ]
    for m in sorted(manifests, key=lambda x: str(x["arch"])):
        arch = str(m["arch"])
        totals = m["totals"]
        fp = m.get("pgp_fingerprint") or "n/a"
        lines.extend(
            [
                f"## `{arch}` (`zstd -{m['zstd_level']}`, PGP `{fp}`)",
                "",
                f"- Upstream total: `{totals['non_dir_members']}` non-dir members, `{format_mib(int(totals['raw_bytes']))}` raw, `{format_mib(int(totals['compressed_bytes']))}` compressed sum",
                "",
                "| Component | Archive | Compressed | Raw | Files |",
                "|:--|:--|--:|--:|--:|",
            ]
        )
        comps = m["components"]
        assert isinstance(comps, dict)
        for name, info in comps.items():
            lines.append(
                f"| `{name}` | `{info['file']}` | {format_mib(int(info['compressed_bytes']))} | {format_mib(int(info['raw_bytes']))} | {info['files']} |"
            )
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--artifacts-dir", type=Path, required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--distro", required=True)
    p.add_argument("--dry-run", default="false")
    args = p.parse_args(argv)

    tag = f"swift-{args.version}-{args.distro}"
    sha_files = sorted(args.artifacts_dir.glob(f"swift-{args.version}-{args.distro}-*.sha256sums"))
    if not sha_files:
        raise RuntimeError(f"No .sha256sums files found in {args.artifacts_dir} for {tag}")

    for sf in sha_files:
        subprocess.run(["sha256sum", "-c", sf.name], cwd=str(args.artifacts_dir), check=True)

    manifests = [
        json.loads(mf.read_text(encoding="utf-8"))
        for mf in sorted(args.artifacts_dir.glob(f"swift-{args.version}-{args.distro}-*.manifest.json"))
    ]
    notes_path = args.artifacts_dir / f"{tag}-notes.md"
    notes_path.write_text(build_release_notes(args.version, args.distro, manifests), encoding="utf-8")

    assets = sorted(
        p
        for p in args.artifacts_dir.iterdir()
        if p.is_file() and (p.name.endswith(".tar.zst") or p.name.endswith(".sha256sums") or p.name.endswith(".manifest.json"))
    )
    print(f"Verified {len(assets)} release assets for {tag}", flush=True)

    if str(args.dry_run).lower() == "true":
        print(f"Dry run enabled; skipping gh release publish for {tag}", flush=True)
        return 0

    exists = subprocess.run(
        ["gh", "release", "view", tag],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if exists.returncode == 0:
        subprocess.run(["gh", "release", "upload", tag, "--clobber", *[str(a) for a in assets]], check=True)
        subprocess.run(["gh", "release", "edit", tag, "--notes-file", str(notes_path)], check=True)
    else:
        subprocess.run(
            [
                "gh",
                "release",
                "create",
                tag,
                "--title",
                f"Swift {args.version} ({args.distro})",
                "--notes-file",
                str(notes_path),
                *[str(a) for a in assets],
            ],
            check=True,
        )
    print(f"Published release {tag}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
