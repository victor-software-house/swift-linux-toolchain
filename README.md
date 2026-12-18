# swift-linux-toolchain

Modular, `zstd -9` repackaged official Swift Linux toolchains aligned 1:1 with upstream `swiftlang/swift` components (`utils/build-presets.ini`).

Every release downloads the official `.tar.gz` and `.tar.gz.sig` from `download.swift.org`, verifies the OpenPGP signature against pinned release keys in `keys/allowed-fingerprints.txt`, strips the leading release folder so every archive extracts cleanly as `usr/...`, asserts a 100% lossless disjoint split with zero cross-component links, checks that every `.tar.zst` asset stays below 512 MB, and runs native `ldd` and compiler/tool smoke tests across all 9 layers on both `x86_64` and `aarch64`.

## Components

| Component | Contents | Typical use |
|:--|:--|:--|
| `core` | `swift`, `swiftc`, `swift-package`, Swift Testing, XCTest, `clang`, `lld`, runtime `.so`s | Always installed (`swift build`, `swift test`, API digester) |
| `format` | `usr/bin/swift-format` | Formatting & strict lint jobs |
| `docc` | `usr/bin/docc`, `usr/share/docc` | Documentation builds |
| `static-stdlib` | `usr/lib/swift_static` | `--static-swift-stdlib` glibc builds |
| `wasm` | `usr/bin/wasmkit` | WebAssembly runtime execution |
| `clangd` | `usr/bin/clangd` | C/C++ language server |
| `lsp` | `usr/bin/sourcekit-lsp`, `usr/lib/libsourcekitdInProc.so*` | Swift LSP |
| `lldb` | `usr/bin/lldb*`, `usr/bin/repl_swift`, `liblldb*`, bundled Python | Debugging & REPL |
| `embedded` | `usr/lib/swift/embedded` | Embedded Swift stdlib |

## Usage

All `.tar.zst` archives share the same `usr/...` layout, so `core` and any subset of overlays extract cleanly into one directory:

```sh
tar --zstd -xf swift-6.4.4-ubuntu26.04-x86_64-core.tar.zst -C /opt/swift
tar --zstd -xf swift-6.4.4-ubuntu26.04-x86_64-format.tar.zst -C /opt/swift
export PATH="/opt/swift/usr/bin:$PATH"
```
