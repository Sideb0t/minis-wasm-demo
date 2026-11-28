# Tiny ARM64 Mach-O two-segment smoke loader

This directory is an isolated, original-code prototype. It demonstrates a narrow path from a Mach-O file to an entry point; it is **not** an iOS runtime and does not load Henge, LiveContainer, Henge's test app, or arbitrary IPA files.

## What it does

`make_fixture.py` creates one synthetic, little-endian ARM64 `MH_EXECUTE` Mach-O with two page-aligned segments: `__TEXT` and `__DATA`. The file-backed text segment is 16 KiB and includes one `LC_MAIN` entry point. The data segment has 16 initialized bytes and a larger virtual size, so its remaining bytes are zero-fill. Its original entry sequence is `movz w0, #42; ret x30`.

`symbol_link.py` creates two synthetic ARM64 `MH_OBJECT` files: a caller with one undefined external `_answer` and an `ARM64_RELOC_BRANCH26`, and a provider that defines `_answer`. It accepts only that exact one-section/one-symbol shape, resolves the symbol, patches a whitelisted `B` instruction, and emits a synthetic `MH_EXECUTE` fixture. This demonstrates one static symbol resolution and one relocation; it is not a general Mach-O linker.

`macho_loader.c` validates the exact header, the two segment commands, their file/virtual ranges and protections, the entry offset, and either of two byte-for-byte whitelisted code sequences: the original return-42 body or the linked tail-branch to `_answer`. On Linux/AArch64 only, it reserves a non-executable address range, maps each segment at its relative virtual address, copies file-backed contents, keeps the `__DATA` zero-fill tail cleared, applies final per-segment protections (`__TEXT` RX and `__DATA` RW), and calls the entry. It will not execute arbitrary Mach-O code. On other CPUs it validates the fixture and reports `NATIVE_EXEC_SKIPPED`.

`step_test.py` checks the same narrow image layout and interprets only `MOVZ W0,#imm16` and `RET X30`. Its `MODEL_EXEC_OK` output is a software-model result, **not** native ARM64 execution and not proof of Linux mapping behavior.

## Run the checks

Requires Python 3 and a C compiler such as `gcc` or `clang`:

```sh
./test.sh
```

The test checks the original host parser/software interpreter, verifies successful symbol resolution plus rejection of unresolved symbols, wrong CPUs, unsupported relocations and modified code, and checks that the loader refuses overlapping segments, invalid entries and a changed linked branch. If `aarch64-linux-gnu-gcc` and `qemu-aarch64` are installed, it statically cross-compiles the loader and runs both safe fixtures under **QEMU user-mode**. The linked fixture must return `42` through its provider function. QEMU user-mode emulates an AArch64 Linux process; it is not a physical Minis test, full-system iOS emulation, or proof that an iOS `.app` can run.

On a physical AArch64 Linux host with executable anonymous mappings permitted and a page size compatible with the fixture, the native loader can test its segment mapping/protection path. The sandbox is x86_64, so its native build reports `NATIVE_EXEC_SKIPPED`; a QEMU result is useful verification but does not replace a physical Minis test.

## Scope and safety

This is a two-segment mechanics test plus one deliberately tiny static-linking case, not a general Mach-O loader or linker. The two object fixtures have one section and one symbol each; only one external branch relocation is supported. There are no dynamic libraries, dyld metadata/fixups, code signatures, entitlements, Objective-C/Swift runtime, thread-local variables, Darwin syscalls, process startup, iOS frameworks, UIKit, graphics, app container, or Apple services. It does not read or execute an IPA. A successful return-42 test proves only that these exact synthetic instructions, mapping, basic protections, zero-fill, symbol resolution and entry call work in the tested QEMU Linux process. It does not demonstrate that any real iOS `.app` can run on Linux.

## Next technical barrier

The repository-level IPA inspector reads `LC_ID_DYLIB`, `LC_RPATH`, typed dylib load commands, `LC_SEGMENT_64`, `LC_MAIN`, and the declared ranges of chained-fixup, classic dyld-info, and export-trie tables. It checks only direct dependencies of the main executable and does not decode fixups, follow transitive dependencies, map segments, or load code. The parser was also exercised read-only against the supplied LiveContainer 3.8.10 IPA; that private sample is not included in this repository, and the checked-in format tests remain synthetic.

That real package contained 11 arm64 iOS Mach-O images: 9 declare chained fixups and 2 use classic dyld opcode tables. Its main executable has `__PAGEZERO`, `__TEXT`, `__DATA_CONST`, `__DATA`, and `__LINKEDIT`; its `LC_MAIN` entry maps into executable `__TEXT`. The next loader milestone is therefore to materialize real segment layouts, then decode/apply chained fixups and the legacy rebase/bind streams before attempting even a controlled entry-point test. This inspector reports ranges only, and this prototype still rejects real images and implements none of that dynamic-loading path.

Even a broader Mach-O loader would not by itself provide LiveContainer-like behavior on Linux. The app would also need compatible Darwin system calls, Apple runtime libraries, Objective-C/Swift initialization, UIKit and other iOS frameworks, graphics, signing-related behavior and app services. Linux Minis does not supply those iOS components. The current result is therefore only a synthetic ARM64 Linux test, not an imported or launched iOS `.app`.

Henge's public source illustrates the missing layers, but is not a drop-in runtime for this target:

- [Henge architecture](https://github.com/Leviidev/Henge/blob/main/docs/architecture.md) describes an ARM64-to-ARM64 JIT for a macOS guest, not an iOS-app-to-Linux compatibility layer.
- [Henge TL loader](https://github.com/Leviidev/Henge/blob/main/tl/loader/tl_loader.c) loads macOS ARM64 apps inside an iOS host and integrates with Apple libraries/runtimes; its build path uses Apple's toolchain and frameworks, not Alpine Linux.
- Henge is [GPL-2.0-or-later](https://github.com/Leviidev/Henge/blob/main/LICENSE). This prototype is an independent, deliberately tiny test and does not copy its code.

The supplied LiveContainer analyzer report likewise identifies an iOS `arm64` Mach-O with UIKit, SwiftUI and many Apple libraries, far beyond this fixture's intentionally empty dependency set.
