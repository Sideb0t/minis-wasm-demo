# Test-only Mach-O `dlopen` / `dlsym` prototype

This isolated prototype exercises one generated ARM64 iOS-style `.app` bundle and one exact `Frameworks/libAnswer.dylib`. The generated app really calls the test API slots for `macho_dlopen` and `macho_dlsym`, then calls the returned `_fixture_answer` address; the function returns `1337` under Linux/AArch64 QEMU.

The runtime reuses the project's bounded Mach-O parser and mapper, and its own resolver reads the dylib's Mach-O export trie. It does **not** call Linux ELF `dlopen`/`dlsym` or include `<dlfcn.h>`. The returned handle is one controlled singleton. `macho_dlsym` accepts only regular export-trie entries from that handle whose address lands in file-backed executable `__TEXT`.

It fails closed on any path other than `Frameworks/libAnswer.dylib`, any mode other than the fixture's `RTLD_NOW` value, malformed or non-ARM64 Mach-O, other layouts, non-iOS platform declarations, load commands other than the small allowlist, dependency/cyclic-dependency commands, export-trie cycles/shared nodes, re-exports, resolver exports, and constructor mechanisms (`LC_ROUTINES_64` or any non-empty section table). It does not resolve a dependency graph, execute initializers, or provide a general dyld implementation.

Run from the repository root:

```sh
python3 -m unittest -v test_dyld_macho_dlopen
```

The test compiles a static EM_AARCH64 fixture runner and executes it with `qemu-aarch64`. The test-only runtime is not linked into `app_macho_exec.py`, `app_runner.py`, or `server.py`; production `/launch` remains disabled. Passing QEMU fixtures do not launch LiveContainer, validate a physical Minis sandbox, or establish compatibility with other `.app` bundles.
