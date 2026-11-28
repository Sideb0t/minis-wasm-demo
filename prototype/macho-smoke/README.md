# Tiny ARM64 Mach-O two-segment smoke loader

This directory is an isolated, original-code prototype. It demonstrates a narrow path from a Mach-O file to an entry point; it is **not** an iOS runtime and does not load Henge, LiveContainer, Henge's test app, or arbitrary IPA files.

## What it does

`make_fixture.py` creates one synthetic, little-endian ARM64 `MH_EXECUTE` Mach-O with two page-aligned segments: `__TEXT` and `__DATA`. The file-backed text segment is 16 KiB and includes one `LC_MAIN` entry point. The data segment has 16 initialized bytes and a larger virtual size, so its remaining bytes are zero-fill. The only instructions are `movz w0, #42; ret x30`.

`macho_loader.c` validates the exact header, the two segment commands, their file/virtual ranges and protections, the entry offset, and the known code/data bytes. On Linux/AArch64 only, it reserves a non-executable address range, maps each segment at its relative virtual address, copies file-backed contents, keeps the `__DATA` zero-fill tail cleared, applies final per-segment protections (`__TEXT` RX and `__DATA` RW), and calls the entry. The fixture code is still whitelisted byte-for-byte; this loader will not execute arbitrary Mach-O code. On other CPUs it validates the fixture and reports `NATIVE_EXEC_SKIPPED`.

`step_test.py` checks the same narrow image layout and interprets only `MOVZ W0,#imm16` and `RET X30`. Its `MODEL_EXEC_OK` output is a software-model result, **not** native ARM64 execution and not proof of Linux mapping behavior.

## Run the checks

Requires Python 3 and a C compiler such as `gcc` or `clang`:

```sh
./test.sh
```

The test checks the host parser and the software interpreter, then mutates the code, overlaps the segments, and points `LC_MAIN` into `__DATA` to ensure these inputs are refused. If `aarch64-linux-gnu-gcc` and `qemu-aarch64` are installed, it also statically cross-compiles the loader and runs the valid fixture under **QEMU user-mode**. The expected QEMU marker is `ARM64_ENTRY_EXEC_OK result=42 segments=2 data=OK zerofill=OK`; the malformed variants must be rejected before execution. QEMU user-mode emulates an AArch64 Linux process; it is not a physical ARM64 test, not full-system iOS emulation, and not the Minis device.

On a physical AArch64 Linux host with executable anonymous mappings permitted and a page size compatible with the fixture, the native loader can test its segment mapping/protection path. The sandbox is x86_64, so its native build reports `NATIVE_EXEC_SKIPPED`; a QEMU result is useful verification but does not replace a physical Minis test.

## Scope and safety

This is a two-segment mechanics test, not a general Mach-O loader. The fixture has no imports, dyld metadata, relocations, code signature, entitlements, Objective-C/Swift runtime, thread-local variables, syscalls, process startup, iOS frameworks, UIKit, graphics, app container, or Apple services. It does not read or execute an IPA. A successful return-42 test proves only that this exact synthetic fixture's segment mapping, basic protections, zero-fill and entry call work in the tested environment. It does not demonstrate that any real iOS `.app` can run on Linux.

## Why the next layers remain substantial

A real app typically brings many more load commands, segments and sections, dynamic dependencies, dyld fixups, signing/encryption details, runtime initialization and calls into Darwin/iOS frameworks. The earlier IPA inspector can identify some of these requirements, but this loader does not implement them. A real iOS app would still need a compatible Darwin/iOS runtime and system frameworks; adding a second segment does not provide those.

Henge's public source illustrates the missing layers, but is not a drop-in runtime for this target:

- [Henge architecture](https://github.com/Leviidev/Henge/blob/main/docs/architecture.md) describes an ARM64-to-ARM64 JIT for a macOS guest, not an iOS-app-to-Linux compatibility layer.
- [Henge TL loader](https://github.com/Leviidev/Henge/blob/main/tl/loader/tl_loader.c) loads macOS ARM64 apps inside an iOS host and integrates with Apple libraries/runtimes; its build path uses Apple's toolchain and frameworks, not Alpine Linux.
- Henge is [GPL-2.0-or-later](https://github.com/Leviidev/Henge/blob/main/LICENSE). This prototype is an independent, deliberately tiny test and does not copy its code.

The supplied LiveContainer analyzer report likewise identifies an iOS `arm64` Mach-O with UIKit, SwiftUI and many Apple libraries, far beyond this fixture's intentionally empty dependency set.
