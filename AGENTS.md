# swift-linux-toolchain

Repackages official Swift Linux `.tar.gz` toolchains into modular, deterministically sorted `.tar.zst` archives aligned 1:1 with upstream `swiftlang/swift/utils/build-presets.ini`.

## Invariants

1. **PGP verification before extraction:** Every upstream archive is verified against a pinned fingerprint in `keys/allowed-fingerprints.txt` (from `https://www.swift.org/keys/all-keys.asc`) before touching its payload.
2. **Upstream-aligned, disjoint, lossless split:** Every non-directory tar member belongs to exactly one of the 9 components (`core`, `format`, `docc`, `static-stdlib`, `wasm`, `clangd`, `lsp`, `lldb`, `embedded`). The union equals the upstream tarball byte-for-byte with zero dropped files, zero cross-component hardlinks, and zero cross-component symlinks.
3. **Edge-cacheable asset size:** Every `.tar.zst` output must stay strictly under 512,000,000 bytes (Cloudflare Cache API limit).
4. **Public-repo hygiene:** Keep local paths, machine names, private repository names, and internal URLs out of all committed files, workflows, and logs.
