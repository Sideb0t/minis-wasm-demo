#!/usr/bin/env python3
"""Load a closed set of synthetic ARM64 Mach-O images into bytearray models.

This is a deterministic loader model for tests, not a native runtime: it does
not execute code, open host libraries, map OS memory, implement Darwin, or
provide isolation. Every dependency image must be supplied explicitly.
"""
from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Any, Mapping

from dyld_chained import (
    ChainedFixupError,
    SegmentImage,
    AppliedFixup,
    apply_chained_fixups,
    decode_chained_fixups,
)
from dyld_exports import ExportTrieError, MAX_EXPORTS, MAX_EXPORT_TRIE_BYTES, decode_exports_trie
from dyld_symbol_resolver import (
    ImageSymbolTable,
    MAX_SYMBOL_IMAGES,
    SymbolResolutionError,
    resolve_chained_imports,
)
from ipa_analyzer import AnalysisError, inspect_macho

MAX_IMAGE_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_FILE_BYTES = 128 * 1024 * 1024
MAX_IMAGE_MEMORY_BYTES = 64 * 1024 * 1024
MAX_TOTAL_MEMORY_BYTES = 256 * 1024 * 1024
MAX_SEGMENTS_PER_IMAGE = 256
MAX_EXPORT_TABLES_PER_IMAGE = 32
MAX_EXPORT_BYTES_PER_IMAGE = 16 * 1024 * 1024
PAGE_ALIGNMENT = 0x1000
UINT64_MAX = (1 << 64) - 1


class SyntheticDyldLoadError(ValueError):
    """An image set is malformed or outside the synthetic loader's limits."""


@dataclass
class LoadedImageModel:
    """One mapped image model; segment buffers are mutable test-only memory."""

    identity: str
    file_type: str
    load_base: int
    image_size: int
    segments: list[SegmentImage]
    symbol_table: ImageSymbolTable
    applied_fixups: list[AppliedFixup]

    def segment(self, name: str) -> SegmentImage:
        matches = [item for item in self.segments if item.name == name]
        if len(matches) != 1:
            raise SyntheticDyldLoadError(f"expected exactly one {name!r} segment in {self.identity!r}")
        return matches[0]


@dataclass
class _ImageSpec:
    identity: str
    file_type: str
    data: bytes
    slice_info: dict[str, Any]
    preferred_base: int
    load_base: int
    image_size: int
    segments: list[SegmentImage]
    exports: tuple[dict[str, Any], ...]
    dependencies: tuple[str, ...]
    fixup_blob: bytes | None


def _integer(record: Mapping[str, Any], field: str, label: str) -> int:
    value = record.get(field)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise SyntheticDyldLoadError(f"{label} has an invalid {field}")
    return value


def _export_ranges(slice_info: dict[str, Any]) -> list[tuple[int, int]]:
    fixups = slice_info.get("dyld_fixups") or {}
    ranges: dict[tuple[int, int], None] = {}
    for item in fixups.get("exports_trie", []):
        ranges[(item.get("offset_bytes", 0), item.get("size_bytes", 0))] = None
    for record in fixups.get("classic_dyld_info", []):
        item = record.get("export", {})
        ranges[(item.get("offset_bytes", 0), item.get("size_bytes", 0))] = None
    return sorted((offset, size) for offset, size in ranges if size)


def _parse_image(identity: str, data: bytes, requested_base: int | None) -> _ImageSpec:
    if not isinstance(data, bytes) or not data or len(data) > MAX_IMAGE_FILE_BYTES:
        raise SyntheticDyldLoadError(f"{identity!r} image must be bytes from 1 to {MAX_IMAGE_FILE_BYTES} bytes")
    if data[:4] != b"\xcf\xfa\xed\xfe":
        raise SyntheticDyldLoadError(f"{identity!r} is not little-endian 64-bit Mach-O")
    try:
        report = inspect_macho(io.BytesIO(data), len(data))
    except AnalysisError as exc:
        raise SyntheticDyldLoadError(f"{identity!r} Mach-O inspection failed: {exc}") from exc
    if report.get("format") != "Mach-O" or report.get("universal") is True:
        raise SyntheticDyldLoadError("synthetic loading accepts only thin Mach-O images")
    architectures = report.get("architectures") or []
    if len(architectures) != 1:
        raise SyntheticDyldLoadError(f"{identity!r} must contain exactly one architecture slice")
    info = architectures[0]
    if info.get("architecture") != "arm64" or info.get("bits") != 64:
        raise SyntheticDyldLoadError(f"{identity!r} must be a 64-bit ARM64 image")
    file_type = info.get("file_type")
    if file_type not in ("executable", "dylib"):
        raise SyntheticDyldLoadError(f"{identity!r} must be MH_EXECUTE or MH_DYLIB")
    if info.get("encrypted") is True:
        raise SyntheticDyldLoadError(f"{identity!r} is encrypted")

    fixups = info.get("dyld_fixups") or {}
    for record in fixups.get("classic_dyld_info", []):
        if any(record.get(kind, {}).get("size_bytes", 0)
               for kind in ("rebase", "bind", "weak_bind", "lazy_bind")):
            raise SyntheticDyldLoadError("classic dyld rebase/bind streams are not supported by this model")
    chained = fixups.get("chained", [])
    if len(chained) > 1:
        raise SyntheticDyldLoadError("multiple chained-fixup commands are not supported")

    raw_segments = info.get("segments") or []
    if not raw_segments or len(raw_segments) > MAX_SEGMENTS_PER_IMAGE:
        raise SyntheticDyldLoadError(f"{identity!r} segment count is empty or exceeds {MAX_SEGMENTS_PER_IMAGE}")
    real_segments = []
    for raw in raw_segments:
        vmaddr = int(raw.get("vm_address", "0"), 16)
        vmsize = _integer(raw, "vm_size_bytes", "segment")
        if vmsize and raw.get("name") != "__PAGEZERO":
            real_segments.append((vmaddr, vmsize, raw))
    if not real_segments:
        raise SyntheticDyldLoadError(f"{identity!r} has no mappable image segments")
    preferred_base = min(vmaddr for vmaddr, _size, _raw in real_segments)
    image_end = max(vmaddr + size for vmaddr, size, _raw in real_segments)
    if image_end > UINT64_MAX + 1 or image_end <= preferred_base:
        raise SyntheticDyldLoadError(f"{identity!r} virtual image range overflows")
    image_size = image_end - preferred_base
    if image_size > MAX_IMAGE_MEMORY_BYTES:
        raise SyntheticDyldLoadError(f"{identity!r} virtual image exceeds {MAX_IMAGE_MEMORY_BYTES} bytes")
    load_base = preferred_base if requested_base is None else requested_base
    if not isinstance(load_base, int) or isinstance(load_base, bool) or not 0 <= load_base <= UINT64_MAX:
        raise SyntheticDyldLoadError(f"{identity!r} load base is invalid")
    if load_base % PAGE_ALIGNMENT:
        raise SyntheticDyldLoadError(f"{identity!r} load base is not page-aligned")
    slide = load_base - preferred_base

    mapped_segments: list[SegmentImage] = []
    mapped_ranges: list[tuple[int, int]] = []
    image_memory = 0
    for raw in raw_segments:
        name = raw.get("name")
        if not isinstance(name, str) or not name:
            raise SyntheticDyldLoadError(f"{identity!r} contains a segment without a name")
        vmaddr = int(raw.get("vm_address", "0"), 16)
        vmsize = _integer(raw, "vm_size_bytes", "segment")
        fileoff = _integer(raw, "file_offset_bytes", "segment")
        filesize = _integer(raw, "file_size_bytes", "segment")
        if filesize > vmsize or fileoff > len(data) or filesize > len(data) - fileoff:
            raise SyntheticDyldLoadError(f"{identity!r} segment file range is invalid")
        if name == "__PAGEZERO" and vmsize and filesize == 0:
            loaded_vmaddr = vmaddr + slide
            if loaded_vmaddr < 0 or loaded_vmaddr > UINT64_MAX or vmsize > UINT64_MAX + 1 - loaded_vmaddr:
                raise SyntheticDyldLoadError(f"{identity!r} slid __PAGEZERO range overflows")
            mapped_segments.append(SegmentImage(name, loaded_vmaddr, vmsize, b""))
            continue
        if not vmsize:
            mapped_segments.append(SegmentImage(name, vmaddr + slide, 0, bytearray()))
            continue
        protection = raw.get("initial_protection", "")
        if "w" in protection and "x" in protection:
            raise SyntheticDyldLoadError(f"{identity!r} has an initially writable and executable segment")
        if vmaddr % PAGE_ALIGNMENT or vmsize % PAGE_ALIGNMENT:
            raise SyntheticDyldLoadError(f"{identity!r} segment VM range is not page-aligned")
        loaded_vmaddr = vmaddr + slide
        if loaded_vmaddr < 0 or loaded_vmaddr > UINT64_MAX or vmsize > UINT64_MAX + 1 - loaded_vmaddr:
            raise SyntheticDyldLoadError(f"{identity!r} slid segment VM range overflows")
        end = loaded_vmaddr + vmsize
        if any(loaded_vmaddr < prior_end and prior_start < end for prior_start, prior_end in mapped_ranges):
            raise SyntheticDyldLoadError(f"{identity!r} contains overlapping segment VM ranges")
        mapped_ranges.append((loaded_vmaddr, end))
        image_memory += vmsize
        if image_memory > MAX_IMAGE_MEMORY_BYTES:
            raise SyntheticDyldLoadError(f"{identity!r} mapped segment bytes exceed the image memory limit")
        segment_data = bytearray(vmsize)
        if filesize:
            segment_data[:filesize] = data[fileoff:fileoff + filesize]
        mapped_segments.append(SegmentImage(name, loaded_vmaddr, vmsize, segment_data))

    exports: list[dict[str, Any]] = []
    export_bytes = 0
    ranges = _export_ranges(info)
    if len(ranges) > MAX_EXPORT_TABLES_PER_IMAGE:
        raise SyntheticDyldLoadError(f"{identity!r} export table count exceeds {MAX_EXPORT_TABLES_PER_IMAGE}")
    linkedit = [
        (raw.get("file_offset_bytes", 0), raw.get("file_size_bytes", 0))
        for raw in raw_segments if raw.get("name") == "__LINKEDIT"
    ]
    for offset, size in ranges:
        if size > MAX_EXPORT_TRIE_BYTES or export_bytes + size > MAX_EXPORT_BYTES_PER_IMAGE:
            raise SyntheticDyldLoadError(f"{identity!r} export data exceeds its configured limit")
        if not any(offset >= start and offset + size <= start + length for start, length in linkedit):
            raise SyntheticDyldLoadError(f"{identity!r} export trie is not contained in __LINKEDIT")
        try:
            decoded = decode_exports_trie(data[offset:offset + size])
        except ExportTrieError as exc:
            raise SyntheticDyldLoadError(f"{identity!r} export trie is invalid: {exc}") from exc
        if len(exports) + len(decoded) > MAX_EXPORTS:
            raise SyntheticDyldLoadError(f"{identity!r} exports exceed {MAX_EXPORTS}")
        exports.extend(decoded)
        export_bytes += size

    for export in exports:
        if export.get("reexport") or export.get("kind") != "regular":
            continue
        target = load_base + export["address"]
        if not any(
            segment.vmsize and segment.name != "__PAGEZERO"
            and segment.vmaddr <= target < segment.vmaddr + segment.vmsize
            for segment in mapped_segments
        ):
            raise SyntheticDyldLoadError(f"{identity!r} export {export['name']!r} is outside mapped segments")

    dependencies = tuple(item.get("install_name", "") for item in info.get("dependencies", []))
    if file_type == "dylib":
        dylib_id = info.get("dylib_id")
        if not isinstance(dylib_id, str) or not dylib_id:
            raise SyntheticDyldLoadError(f"{identity!r} MH_DYLIB is missing LC_ID_DYLIB")
        if identity != dylib_id:
            raise SyntheticDyldLoadError(f"embedded image key {identity!r} does not match LC_ID_DYLIB {dylib_id!r}")

    fixup_blob = None
    if chained and chained[0].get("size_bytes", 0):
        offset = _integer(chained[0], "offset_bytes", "chained-fixups command")
        size = _integer(chained[0], "size_bytes", "chained-fixups command")
        if size > MAX_EXPORT_BYTES_PER_IMAGE:
            raise SyntheticDyldLoadError(f"{identity!r} chained-fixups data exceeds its configured limit")
        if not any(offset >= start and offset + size <= start + length for start, length in linkedit):
            raise SyntheticDyldLoadError(f"{identity!r} chained-fixups data is not contained in __LINKEDIT")
        fixup_blob = data[offset:offset + size]

    return _ImageSpec(
        identity=identity,
        file_type=file_type,
        data=data,
        slice_info=info,
        preferred_base=preferred_base,
        load_base=load_base,
        image_size=image_size,
        segments=mapped_segments,
        exports=tuple(exports),
        dependencies=dependencies,
        fixup_blob=fixup_blob,
    )


def load_synthetic_images(
    main_image: bytes,
    embedded_dylibs: Mapping[str, bytes],
    load_addresses: Mapping[str, int] | None = None,
) -> dict[str, LoadedImageModel]:
    """Map one executable and an explicit closed set of embedded ARM64 dylibs.

    This function operates only on bytearrays for deterministic tests. All
    dependency names must be present in ``embedded_dylibs``; system libraries,
    classic dyld opcodes, TLS, Objective-C, and actual native execution are out
    of scope. ``load_addresses`` may override preferred image bases.
    """
    if not isinstance(embedded_dylibs, Mapping) or len(embedded_dylibs) + 1 > MAX_SYMBOL_IMAGES:
        raise SyntheticDyldLoadError(f"image set exceeds the {MAX_SYMBOL_IMAGES}-image limit")
    if load_addresses is None:
        load_addresses = {}
    if not isinstance(load_addresses, Mapping):
        raise SyntheticDyldLoadError("load_addresses must be a mapping")
    if any(key not in {"@main", *embedded_dylibs.keys()} for key in load_addresses):
        raise SyntheticDyldLoadError("load_addresses contains an unknown image key")

    total_file_bytes = len(main_image) if isinstance(main_image, bytes) else MAX_TOTAL_FILE_BYTES + 1
    total_file_bytes += sum(len(data) for data in embedded_dylibs.values() if isinstance(data, bytes))
    if total_file_bytes > MAX_TOTAL_FILE_BYTES:
        raise SyntheticDyldLoadError(f"image set exceeds {MAX_TOTAL_FILE_BYTES} input bytes")

    specs = [_parse_image("@main", main_image, load_addresses.get("@main"))]
    for install_name, data in embedded_dylibs.items():
        if not isinstance(install_name, str) or not install_name:
            raise SyntheticDyldLoadError("embedded dylib keys must be nonempty install names")
        specs.append(_parse_image(install_name, data, load_addresses.get(install_name)))

    by_identity = {spec.identity: spec for spec in specs}
    if len(by_identity) != len(specs):
        raise SyntheticDyldLoadError("image set contains duplicate identities")
    for spec in specs:
        missing = [name for name in spec.dependencies if name not in by_identity]
        if missing:
            raise SyntheticDyldLoadError(
                f"{spec.identity!r} has dependency images that were not supplied: {', '.join(missing[:4])}"
            )

    occupied: list[tuple[int, int, str]] = []
    total_memory = 0
    for spec in specs:
        for segment in spec.segments:
            if not segment.vmsize or segment.name == "__PAGEZERO":
                continue
            start = segment.vmaddr
            end = start + segment.vmsize
            if any(start < prior_end and prior_start < end for prior_start, prior_end, _name in occupied):
                raise SyntheticDyldLoadError(f"mapped image segment overlaps an already loaded image: {spec.identity!r}")
            occupied.append((start, end, spec.identity))
            total_memory += len(segment.data)
            if total_memory > MAX_TOTAL_MEMORY_BYTES:
                raise SyntheticDyldLoadError(f"mapped image set exceeds {MAX_TOTAL_MEMORY_BYTES} bytes")

    symbol_tables = {
        spec.identity: ImageSymbolTable(
            install_name=spec.identity,
            load_address=spec.load_base,
            image_size=spec.image_size,
            dependencies=spec.dependencies,
            exports=spec.exports,
        )
        for spec in specs
    }
    dylib_symbols = {name: table for name, table in symbol_tables.items() if name != "@main"}
    loaded: dict[str, LoadedImageModel] = {}
    for spec in specs:
        applied: list[AppliedFixup] = []
        if spec.fixup_blob is not None:
            image_base = spec.load_base
            try:
                records = decode_chained_fixups(spec.fixup_blob, spec.segments, image_base)
                resolver_root = symbol_tables[spec.identity]
                addresses = resolve_chained_imports(records, resolver_root, dylib_symbols)
                applied = apply_chained_fixups(
                    spec.fixup_blob, spec.segments, image_base, addresses
                )
            except (ChainedFixupError, SymbolResolutionError) as exc:
                raise SyntheticDyldLoadError(f"{spec.identity!r} chained fixups failed: {exc}") from exc
        loaded[spec.identity] = LoadedImageModel(
            identity=spec.identity,
            file_type=spec.file_type,
            load_base=spec.load_base,
            image_size=spec.image_size,
            segments=spec.segments,
            symbol_table=symbol_tables[spec.identity],
            applied_fixups=applied,
        )
    return loaded
