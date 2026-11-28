# Test-only libSystem-to-Linux libc bridge

This prototype is not imported by `app_runner.py`, `server.py`, or the production Mach-O helper. It binds only eight reviewed names by direct, typed references to Linux libc (`&strlen`, `&getenv`, and so on); it does not call `dlsym` or search arbitrary host symbols. The generated fixture runs as a statically linked Linux/AArch64 ELF under `qemu-aarch64`, not as a Mach-O image or an iOS app.

From the repository root, run the complete Python suite; `test_dyld_libsystem_bridge.py` generates the C fixture, cross-compiles it, checks that its ELF machine is AArch64, and executes it under QEMU:

```sh
python3 -m unittest -v
```

Or reproduce the bridge test directly:

```sh
python3 -m unittest -v test_dyld_libsystem_bridge
```

The fixture validates the typed calls to `strlen`, `getenv`, variadic `snprintf`, and `fopen`/`fgets`/`fclose`/`remove`. File operations use only a fresh `/tmp` path returned by `mkstemp`; `fopen` is read-only and `remove` receives only that exact temporary path. `_abort` is included in the explicit address allowlist but is deliberately never called.

The fixture also asserts that `___stack_chk_fail`, `___stack_chk_guard`, `_dlopen`, and `_dlsym` return a runtime-required failure, and that unknown symbols fail closed. This does not implement Darwin `libSystem`, dyld, stack-protector semantics, an iOS ABI/runtime, filesystem policy, or launch support. Production `/launch` remains disabled.
