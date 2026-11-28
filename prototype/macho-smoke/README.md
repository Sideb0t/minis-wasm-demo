# Tiny ARM64 Mach-O smoke loader

This directory is an isolated, original-code prototype. It demonstrates a very narrow path from a Mach-O file to an entry point; it is **not** an iOS runtime and does not load Henge, LiveContainer, Henge's test app, or arbitrary IPA files.

## What it does

`make_fixture.py` creates one 136-byte, synthetic, little-endian ARM64 `MH_EXECUTE` Mach-O. It has one `__TEXT` segment, one `LC_MAIN` entry point, no imports, no signatures, no dyld metadata and no external libraries. Its entire program is two ARM64 instructions: `movz w0, #42; ret x30`.

`macho_loader.c` is a deliberately strict Linux C loader. It checks the exact fixture layout and exact instruction bytes. On Linux/AArch64 only, it maps that one segment, copies the fixture, changes the mapping from RW to RX, clears the instruction cache, calls `LC_MAIN` as a C function, and expects return value `42`. It refuses to execute any code that differs from the generated test function. On another CPU architecture it validates the Mach-O and prints `NATIVE_EXEC_SKIPPED`; it does not try to execute ARM64 instructions.

`step_test.py` is an explicit two-opcode interpreter for this fixture. It can verify the entry point and model the result on x86_64, but its `MODEL_EXEC_OK` line is **not native ARM64 execution** and does not prove Linux's ARM64 ABI or memory-protection path.

## Run the checks

Requires Python 3 and a C compiler such as `gcc` or `clang`:

```sh
./test.sh
```

On a physical AArch64 Linux host with executable anonymous mappings permitted, the loader should print `ARM64_ENTRY_EXEC_OK result=42` from the ARM64 CPU. On x86_64, the ordinary host build reports `NATIVE_EXEC_SKIPPED`. If `aarch64-linux-gnu-gcc` and `qemu-aarch64` are installed, the script also statically cross-compiles the loader and runs its AArch64 Linux process under **QEMU user-mode**; the QEMU process maps the Mach-O segment and calls the ARM64 entry, and should print the same `ARM64_ENTRY_EXEC_OK result=42` marker. QEMU user-mode is CPU/process emulation, not a physical ARM64 test, not full-system iOS emulation, and not the Minis device. The script also alters the test instructions and checks that both loaders reject them before execution.

The sandbox is x86_64. It has no physical AArch64 CPU, and this test does not run on the owner's Minis or iPhone. A QEMU success proves only that the tightly constrained loader path works inside an emulated AArch64 Linux process. No command here contacts or changes the Open Minis/iPhone.

## Scope and safety

The loader accepts only this exact generated test file. It does not implement general Mach-O parsing, dynamic linking, `LC_LOAD_DYLIB`, relocations, chained fixups, code signatures, entitlements, Objective-C/Swift runtimes, thread-local variables, syscalls, process startup, iOS frameworks, UIKit, graphics, app containers, or Apple services. A successful return-42 test is a tiny segment/entry/CPU proof, not evidence that any real iOS application can run on Linux. Do not point this prototype at an IPA or an untrusted executable.

## What Henge's public source showed

- Henge's main engine is an ARM64-to-ARM64 JIT for booting a **macOS guest** with its own software MMU and virtual devices; it is not an iOS-app-to-Linux compatibility layer. [Henge architecture](https://github.com/Leviidev/Henge/blob/main/docs/architecture.md)
- Henge also has `tl/loader`, a Mach-O loader for **macOS ARM64 apps running inside Henge's iOS host**. It maps executable segments and loads frameworks, binds imports to the host's Apple libraries or shims, and uses Objective-C/Swift runtime integration. Its own header describes the iOS executable-memory/JIT-region constraint. [TL loader](https://github.com/Leviidev/Henge/blob/main/tl/loader/tl_loader.c) · [TL interface](https://github.com/Leviidev/Henge/blob/main/tl/loader/tl_loader.h)
- Henge's TL build/test path uses Apple's `xcrun`, macOS target binaries and Apple frameworks such as Foundation; the TL tests run natively and through the loader on a Mac. It is not a Linux/Alpine build recipe. [TL Makefile](https://github.com/Leviidev/Henge/blob/main/tl/Makefile)
- Henge is GPL-2.0-or-later. This prototype does not copy its code; it is an independent, deliberately tiny test. [Henge license](https://github.com/Leviidev/Henge/blob/main/LICENSE)

The Henge model is therefore useful as evidence of the missing layers—not as a reusable drop-in runtime for this target. The supplied LiveContainer analyzer report likewise identifies a real iOS `arm64` Mach-O with UIKit, SwiftUI and dozens of Apple libraries, far beyond this test's intentionally empty import table.

## Smallest meaningful next test

The sandbox's QEMU user-mode result is still not a test on the physical Minis. To verify the actual device's kernel, page size and executable-memory policy, this directory would need to be copied there and `./test.sh` run with a C compiler. Even an ARM64 success would prove only a freestanding function call through a minimal Mach-O segment loader. A target app such as Henge or LiveContainer would require an iOS/Darwin runtime and system frameworks that this prototype does not supply.
