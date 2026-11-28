#!/usr/bin/env python3
"""A deliberately small, analysis-only Linux bridge policy for libSystem imports.

This Python module does not discover host addresses, call libc, map a Mach-O image,
or make an app executable. The separate C bridge under prototype/libsystem-bridge
exists only for a generated ARM64/QEMU ABI fixture; it is not wired into this
resolver, the native app runner, or the production HTTP endpoint.
"""
from __future__ import annotations

from typing import Mapping, Sequence

from dyld_chained import DecodedFixup, MAX_FIXUPS, UINT64_MAX
from dyld_symbol_resolver import ImageSymbolTable

LIBSYSTEM_INSTALL_NAME = "/usr/lib/libSystem.B.dylib"

# These are standard C interfaces whose common AArch64 calling convention and
# API-level behavior can be provided by Linux libc. This does not emulate iOS
# filesystem policy, process environment, locale, diagnostics, or sandboxing.
LIBSYSTEM_TO_LINUX_LIBC: dict[str, str] = {
    "_abort": "abort",
    "_fclose": "fclose",
    "_fgets": "fgets",
    "_fopen": "fopen",
    "_getenv": "getenv",
    "_remove": "remove",
    "_snprintf": "snprintf",
    "_strlen": "strlen",
}

# Similar names exist on Linux, but these are not safe direct libc mappings.
# The stack-protector failure routine has a Linux runtime analogue, while its
# guard is an ABI-specific data symbol; neither belongs in the standard-C set.
LIBSYSTEM_RUNTIME_REQUIREMENTS: dict[str, str] = {
    "___stack_chk_fail": "compiler-runtime ABI bridge (Linux has a related failure routine)",
    "___stack_chk_guard": "stack-protector guard storage and ABI semantics",
    "_dlopen": "Mach-O dynamic-loader semantics",
    "_dlsym": "Mach-O dynamic-loader symbol-scope semantics",
}


class LibSystemCompatibilityError(ValueError):
    """A libSystem import is outside the explicitly implemented subset."""


def classify_libsystem_symbol(symbol: str) -> str:
    """Classify a Mach-O symbol without implying that it is runtime-resolvable."""
    if symbol in LIBSYSTEM_TO_LINUX_LIBC:
        return "linux-libc-standard-c"
    if symbol in LIBSYSTEM_RUNTIME_REQUIREMENTS:
        return "runtime-bridge-required"
    return "unknown-or-unreviewed"


def resolve_libsystem_imports(
    fixups: Sequence[DecodedFixup],
    root: ImageSymbolTable,
    linux_libc_addresses: Mapping[str, int],
) -> dict[tuple[int, str], int]:
    """Resolve only supported binds whose positive ordinal names libSystem.

    ``linux_libc_addresses`` is an explicit caller-supplied map keyed by Linux
    libc export names (for example ``"strlen"``). The map exists for synthetic
    resolver tests; production address discovery and ABI adaptation are not done
    here. The isolated C ABI fixture has its own direct, fixed allowlist and
    never supplies addresses to this Python resolver or a Mach-O image.

    Binds to other dependencies are left for a separate provider resolver.
    Rebase records are ignored. Unsupported libSystem imports fail closed.
    """
    if not isinstance(root, ImageSymbolTable):
        raise LibSystemCompatibilityError("root image must be an ImageSymbolTable")
    if not isinstance(linux_libc_addresses, Mapping):
        raise LibSystemCompatibilityError("Linux libc addresses must be supplied as a mapping")
    if len(fixups) > MAX_FIXUPS:
        raise LibSystemCompatibilityError(f"bind count exceeds {MAX_FIXUPS}")
    if not isinstance(root.dependencies, (tuple, list)):
        raise LibSystemCompatibilityError("root image dependencies must be a tuple or list")

    resolved: dict[tuple[int, str], int] = {}
    for fixup in fixups:
        if fixup.kind != "bind":
            continue
        ordinal = fixup.library_ordinal
        if not isinstance(ordinal, int) or isinstance(ordinal, bool) or ordinal <= 0:
            raise LibSystemCompatibilityError("libSystem bridge accepts only positive dependency ordinals")
        if ordinal > len(root.dependencies):
            raise LibSystemCompatibilityError("bind ordinal is outside the root image dependency list")
        if root.dependencies[ordinal - 1] != LIBSYSTEM_INSTALL_NAME:
            continue

        symbol = fixup.symbol
        if not isinstance(symbol, str) or not symbol:
            raise LibSystemCompatibilityError("libSystem bind has no symbol name")
        if fixup.weak_import:
            raise LibSystemCompatibilityError("weak libSystem imports are not implemented")
        linux_symbol = LIBSYSTEM_TO_LINUX_LIBC.get(symbol)
        if linux_symbol is None:
            requirement = LIBSYSTEM_RUNTIME_REQUIREMENTS.get(symbol)
            if requirement is not None:
                raise LibSystemCompatibilityError(f"{symbol} requires {requirement}; it is not a direct libc mapping")
            raise LibSystemCompatibilityError(f"{symbol} is unknown or outside the explicit standard-C allowlist")

        address = linux_libc_addresses.get(linux_symbol)
        if not isinstance(address, int) or isinstance(address, bool) or not 0 <= address <= UINT64_MAX:
            raise LibSystemCompatibilityError(f"no valid supplied Linux libc address for {linux_symbol}")
        addend = fixup.addend
        if not isinstance(addend, int) or isinstance(addend, bool) or addend != 0:
            raise LibSystemCompatibilityError("only zero-addend libSystem binds are implemented")

        key = (ordinal, symbol)
        resolved[key] = address
    return resolved
