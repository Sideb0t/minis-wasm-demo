#!/usr/bin/env python3
"""Resolve chained imports against explicitly supplied local Mach-O exports.

This is a bounded symbol-table resolver for controlled fixtures. It neither
opens nor maps images, and it does not provide system-library lookup or dyld.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from dyld_chained import DecodedFixup, MAX_FIXUPS
from dyld_exports import MAX_EXPORTS, MAX_SYMBOL_NAME_BYTES

MAX_SYMBOL_IMAGES = 128
MAX_DEPENDENCIES_PER_IMAGE = 128
MAX_TOTAL_EXPORTS = 100_000
MAX_REEXPORT_DEPTH = 32
UINT64_MAX = (1 << 64) - 1


class SymbolResolutionError(ValueError):
    """Malformed image symbol metadata or unsupported lookup semantics."""


class SymbolNotFound(SymbolResolutionError):
    """A requested dependency or exported symbol is not present."""


@dataclass(frozen=True)
class ImageSymbolTable:
    """Symbol metadata for one already-selected image, in load-command order."""

    install_name: str
    load_address: int
    image_size: int
    dependencies: tuple[str, ...]
    exports: Sequence[Mapping[str, Any]]


def _validate_image(image: ImageSymbolTable) -> dict[str, Mapping[str, Any]]:
    if not isinstance(image.install_name, str) or not image.install_name or "\0" in image.install_name:
        raise SymbolResolutionError("image install name must be a nonempty string")
    if len(image.install_name.encode("utf-8")) > MAX_SYMBOL_NAME_BYTES:
        raise SymbolResolutionError("image install name exceeds the configured size limit")
    if not isinstance(image.load_address, int) or isinstance(image.load_address, bool) or not 0 <= image.load_address <= UINT64_MAX:
        raise SymbolResolutionError("image load address is outside the 64-bit address range")
    if not isinstance(image.image_size, int) or isinstance(image.image_size, bool) or image.image_size <= 0:
        raise SymbolResolutionError("image size must be a positive integer")
    if image.image_size > UINT64_MAX + 1 - image.load_address:
        raise SymbolResolutionError("image address range overflows 64 bits")
    if not isinstance(image.dependencies, (tuple, list)) or len(image.dependencies) > MAX_DEPENDENCIES_PER_IMAGE:
        raise SymbolResolutionError(f"image dependency count exceeds {MAX_DEPENDENCIES_PER_IMAGE}")
    for dependency in image.dependencies:
        if not isinstance(dependency, str) or not dependency or "\0" in dependency:
            raise SymbolResolutionError("image dependency names must be nonempty strings")
        if len(dependency.encode("utf-8")) > MAX_SYMBOL_NAME_BYTES:
            raise SymbolResolutionError("image dependency name exceeds the configured size limit")
    if not isinstance(image.exports, (tuple, list)) or len(image.exports) > MAX_EXPORTS:
        raise SymbolResolutionError(f"image export count exceeds {MAX_EXPORTS}")

    indexed: dict[str, Mapping[str, Any]] = {}
    for record in image.exports:
        if not isinstance(record, Mapping):
            raise SymbolResolutionError("export records must be mappings")
        name = record.get("name")
        if not isinstance(name, str) or not name or "\0" in name:
            raise SymbolResolutionError("export names must be nonempty strings")
        if len(name.encode("utf-8")) > MAX_SYMBOL_NAME_BYTES:
            raise SymbolResolutionError("export symbol name exceeds the configured limit")
        if name in indexed:
            raise SymbolResolutionError(f"image {image.install_name!r} exports duplicate symbol {name!r}")
        if not isinstance(record.get("reexport", False), bool):
            raise SymbolResolutionError("export re-export marker must be boolean")
        if record.get("reexport", False):
            ordinal = record.get("library_ordinal")
            imported = record.get("imported_name", name)
            if not isinstance(ordinal, int) or isinstance(ordinal, bool):
                raise SymbolResolutionError("re-export library ordinal must be an integer")
            if not isinstance(imported, str) or "\0" in imported:
                raise SymbolResolutionError("re-export imported name is invalid")
        else:
            kind = record.get("kind")
            address = record.get("address")
            if kind not in ("regular", "absolute", "thread-local"):
                raise SymbolResolutionError(f"export {name!r} has an unsupported kind")
            if not isinstance(address, int) or isinstance(address, bool) or not 0 <= address <= UINT64_MAX:
                raise SymbolResolutionError(f"export {name!r} has an invalid address")
            if kind == "regular" and address >= image.image_size:
                raise SymbolResolutionError(f"export {name!r} points outside its image")
        indexed[name] = record
    return indexed


def _target_for_ordinal(
    source: ImageSymbolTable,
    ordinal: int,
    images: Mapping[str, ImageSymbolTable],
) -> ImageSymbolTable:
    if ordinal == 0:
        return source
    if ordinal < 0:
        raise SymbolResolutionError(f"special library ordinal {ordinal} is not supported")
    if ordinal > len(source.dependencies):
        raise SymbolResolutionError(f"library ordinal {ordinal} is outside {source.install_name!r}'s dependency list")
    install_name = source.dependencies[ordinal - 1]
    target = images.get(install_name)
    if target is None:
        raise SymbolNotFound(f"dependency image {install_name!r} is not loaded")
    return target


def resolve_chained_imports(
    fixups: Sequence[DecodedFixup],
    root: ImageSymbolTable,
    images: Mapping[str, ImageSymbolTable],
) -> dict[tuple[int, str], int]:
    """Resolve bind records to image addresses using dylib ordinals.

    The return mapping is keyed by ``(library_ordinal, symbol_name)`` so two
    dependencies may export the same name at different addresses. Missing weak
    imports resolve to zero; unsupported special ordinals and thread-local
    exports fail closed. Re-exports are followed with a cycle/depth limit.
    """
    if len(fixups) > MAX_FIXUPS:
        raise SymbolResolutionError(f"chained bind count exceeds {MAX_FIXUPS}")
    if len(images) + 1 > MAX_SYMBOL_IMAGES:
        raise SymbolResolutionError(f"image count exceeds {MAX_SYMBOL_IMAGES}")
    if not isinstance(root, ImageSymbolTable):
        raise SymbolResolutionError("root image must be an ImageSymbolTable")
    for key, image in images.items():
        if not isinstance(image, ImageSymbolTable):
            raise SymbolResolutionError("image map values must be ImageSymbolTable objects")
        if not isinstance(key, str) or key != image.install_name:
            raise SymbolResolutionError("image map keys must match each image's install name")

    indexed: dict[int, dict[str, Mapping[str, Any]]] = {}
    all_images = [root, *images.values()]
    if len({id(image) for image in all_images}) != len(all_images):
        all_images = list({id(image): image for image in all_images}.values())
    total_exports = 0
    for image in all_images:
        table = _validate_image(image)
        total_exports += len(table)
        if total_exports > MAX_TOTAL_EXPORTS:
            raise SymbolResolutionError(f"total export count exceeds {MAX_TOTAL_EXPORTS}")
        indexed[id(image)] = table

    active: set[tuple[int, str]] = set()

    def resolve_export(image: ImageSymbolTable, name: str, depth: int = 0) -> int:
        if depth > MAX_REEXPORT_DEPTH:
            raise SymbolResolutionError(f"re-export depth exceeds {MAX_REEXPORT_DEPTH}")
        key = (id(image), name)
        if key in active:
            raise SymbolResolutionError("re-export cycle detected")
        record = indexed[id(image)].get(name)
        if record is None:
            raise SymbolNotFound(f"image {image.install_name!r} does not export {name!r}")
        active.add(key)
        try:
            if record.get("reexport", False):
                ordinal = record["library_ordinal"]
                imported_name = record.get("imported_name") or name
                target = _target_for_ordinal(image, ordinal, images)
                return resolve_export(target, imported_name, depth + 1)
            kind = record["kind"]
            if kind == "thread-local":
                raise SymbolResolutionError(f"thread-local export {name!r} is not supported")
            address = record["address"]
            if kind == "absolute":
                return address
            resolved = image.load_address + address
            if resolved > UINT64_MAX:
                raise SymbolResolutionError(f"export address for {name!r} overflows 64 bits")
            return resolved
        finally:
            active.remove(key)

    resolved: dict[tuple[int, str], int] = {}
    for fixup in fixups:
        if fixup.kind != "bind":
            continue
        if not isinstance(fixup.symbol, str) or not fixup.symbol:
            raise SymbolResolutionError("chained bind has no symbol name")
        ordinal = fixup.library_ordinal
        if not isinstance(ordinal, int) or isinstance(ordinal, bool):
            raise SymbolResolutionError("chained bind has an invalid library ordinal")
        key = (ordinal, fixup.symbol)
        try:
            target = _target_for_ordinal(root, ordinal, images)
            address = resolve_export(target, fixup.symbol)
        except SymbolNotFound:
            if not fixup.weak_import:
                raise
            address = 0
        prior = resolved.get(key)
        if prior is not None and prior != address:
            raise SymbolResolutionError(f"symbol {fixup.symbol!r} resolved inconsistently for library ordinal {ordinal}")
        resolved[key] = address
    return resolved
