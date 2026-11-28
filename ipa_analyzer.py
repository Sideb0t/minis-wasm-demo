#!/usr/bin/env python3
"""Safe, read-only inspection of iOS IPA metadata and Mach-O headers.

No app code is executed and archive members are never extracted. Uses only the
Python standard library so it can run on a small Alpine Linux guest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import plistlib
import stat
import struct
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

from dependency_graph import resolve_dependency_graph
from dyld_exports import ExportTrieError, MAX_EXPORTS, MAX_EXPORT_TRIE_BYTES, decode_exports_trie
from ipa_limits import (
    MAX_ARCHIVE_COMPONENT_BYTES,
    MAX_ARCHIVE_ENTRY_BYTES,
    MAX_ARCHIVE_EXPANDED_BYTES,
    MAX_ARCHIVE_MEMBERS,
    MAX_ARCHIVE_PATH_BYTES,
    MAX_ARCHIVE_PATH_PARTS,
    MAX_BINARY_PREFIX_BYTES,
    MAX_BUNDLES,
    MAX_COMPRESSION_RATIO,
    MAX_DYNAMIC_LIBRARIES,
    MAX_EXPORT_BYTES_PER_MACHO,
    MAX_EXPORT_SAMPLE_NAMES,
    MAX_EXPORT_TABLES_PER_MACHO,
    MAX_IPA_BYTES,
    MAX_MACHO_COMMANDS,
    MAX_PLIST_BYTES,
)

LC_SEGMENT_64 = 0x19
LC_DYLD_INFO_COMMANDS = {0x22, 0x80000022}
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_MAIN = 0x80000028

PLATFORM_NAMES = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    5: "bridgeOS",
    6: "Mac Catalyst",
    7: "iOS Simulator",
    8: "tvOS Simulator",
    9: "watchOS Simulator",
    10: "DriverKit",
    11: "visionOS",
    12: "visionOS Simulator",
}
CPU_NAMES = {
    7: "i386",
    12: "arm",
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
}
FILE_TYPES = {
    1: "object",
    2: "executable",
    3: "fixed-VM library",
    4: "core",
    5: "preloaded executable",
    6: "dylib",
    7: "dylinker",
    8: "bundle",
    9: "dylib stub",
    10: "DSYM companion",
}

# Load commands carrying a dylib install name.
DYLIB_LOAD_COMMANDS = {
    0x0C: "load",
    0x18: "weak load",
    0x1F: "re-export",
    0x20: "lazy load",
    0x23: "upward load",
    0x80000018: "weak load",
    0x8000001F: "re-export",
    0x80000023: "upward load",
}
LC_ID_DYLIB = 0x0D
LC_RPATH = 0x8000001C


class AnalysisError(ValueError):
    """An expected, user-correctable IPA parsing or validation error."""


def _version(packed: int) -> str:
    major = (packed >> 16) & 0xFFFF
    minor = (packed >> 8) & 0xFF
    patch = packed & 0xFF
    if patch:
        return f"{major}.{minor}.{patch}"
    return f"{major}.{minor}"


def _cpu_name(cpu_type: int, cpu_subtype: int) -> str:
    name = CPU_NAMES.get(cpu_type, f"CPU type 0x{cpu_type:x}")
    # ARM64 subtype 2 is arm64e. The high byte contains ABI flags.
    if cpu_type == 0x0100000C and (cpu_subtype & 0x00FFFFFF) == 2:
        return "arm64e"
    return name


def _load_command_string(command_data: bytes, endian: str, minimum_offset: int, label: str) -> str:
    if len(command_data) < minimum_offset or minimum_offset < 12:
        raise AnalysisError(f"Mach-O {label} command is truncated.")
    string_offset = struct.unpack_from(endian + "I", command_data, 8)[0]
    if string_offset < minimum_offset or string_offset >= len(command_data):
        raise AnalysisError(f"Mach-O {label} string offset is invalid.")
    terminator = command_data.find(b"\0", string_offset)
    if terminator < 0:
        raise AnalysisError(f"Mach-O {label} string is not NUL-terminated.")
    if terminator == string_offset:
        raise AnalysisError(f"Mach-O {label} string is empty.")
    return command_data[string_offset:terminator].decode("utf-8", "replace")


def _validate_file_range(offset: int, size: int, file_size: int, label: str) -> None:
    if size and (offset > file_size or size > file_size - offset):
        raise AnalysisError(f"Mach-O {label} data range is outside the executable.")


def _protection_name(value: int) -> str:
    return "".join(("r" if value & 1 else "-", "w" if value & 2 else "-", "x" if value & 4 else "-"))


def _parse_thin_macho(data: bytes, file_size: int) -> dict[str, Any]:
    if len(data) < 28:
        raise AnalysisError("Mach-O header is truncated.")

    magic_bytes = data[:4]
    magics = {
        b"\xce\xfa\xed\xfe": ("<", False),  # 32-bit little-endian
        b"\xfe\xed\xfa\xce": (">", False),  # 32-bit big-endian
        b"\xcf\xfa\xed\xfe": ("<", True),   # 64-bit little-endian
        b"\xfe\xed\xfa\xcf": (">", True),   # 64-bit big-endian
    }
    if magic_bytes not in magics:
        raise AnalysisError("Executable is not a recognized Mach-O binary.")
    endian, is_64 = magics[magic_bytes]
    header_size = 32 if is_64 else 28
    if len(data) < header_size:
        raise AnalysisError("Mach-O header is truncated.")

    if is_64:
        _, cpu_type, cpu_subtype, file_type, command_count, command_bytes, flags, _reserved = struct.unpack_from(
            endian + "IiiIIIII", data, 0
        )
    else:
        _, cpu_type, cpu_subtype, file_type, command_count, command_bytes, flags = struct.unpack_from(
            endian + "IiiIIII", data, 0
        )
    if command_count > MAX_MACHO_COMMANDS:
        raise AnalysisError("Mach-O declares an unreasonable number of load commands.")
    if command_bytes > MAX_BINARY_PREFIX_BYTES or header_size + command_bytes > len(data):
        raise AnalysisError("Mach-O load commands exceed the inspected header range.")
    if header_size + command_bytes > file_size:
        raise AnalysisError("Mach-O load commands extend beyond the executable.")

    platform = None
    minimum_os = None
    sdk = None
    crypt_ids: list[int] = []
    has_code_signature = False
    dylibs: list[str] = []
    dependencies: list[dict[str, str]] = []
    rpaths: list[str] = []
    segments: list[dict[str, Any]] = []
    chained_fixups: list[dict[str, int]] = []
    classic_dyld_info: list[dict[str, dict[str, int]]] = []
    exports_tries: list[dict[str, int]] = []
    entry_file_offset = None
    entry_stack_size = None
    dylib_id = None
    command_offset = header_size
    command_end = header_size + command_bytes

    for _ in range(command_count):
        if command_offset + 8 > command_end:
            raise AnalysisError("Mach-O load command table is truncated.")
        command, command_size = struct.unpack_from(endian + "II", data, command_offset)
        if command_size < 8 or command_offset + command_size > command_end:
            raise AnalysisError("Mach-O contains an invalid load command size.")
        command_data = data[command_offset:command_offset + command_size]

        if command == 0x32 and command_size >= 24:  # LC_BUILD_VERSION
            _cmd, _size, platform_id, min_packed, sdk_packed, _tools = struct.unpack_from(
                endian + "IIIIII", command_data, 0
            )
            platform = PLATFORM_NAMES.get(platform_id, f"platform {platform_id}")
            minimum_os = _version(min_packed)
            sdk = _version(sdk_packed)
        elif command == 0x25 and command_size >= 16:  # LC_VERSION_MIN_IPHONEOS
            _cmd, _size, min_packed, sdk_packed = struct.unpack_from(endian + "IIII", command_data, 0)
            platform = "iOS (legacy version command)"
            minimum_os = _version(min_packed)
            sdk = _version(sdk_packed)
        elif command in (0x21, 0x2C) and command_size >= 20:  # LC_ENCRYPTION_INFO(_64)
            crypt_id = struct.unpack_from(endian + "I", command_data, 16)[0]
            crypt_ids.append(crypt_id)
        elif command == 0x1D and command_size >= 16:  # LC_CODE_SIGNATURE
            has_code_signature = True
        elif command in DYLIB_LOAD_COMMANDS:
            if command_size < 24:
                raise AnalysisError("Mach-O dylib load command is truncated.")
            install_name = _load_command_string(command_data, endian, 24, "dylib")
            dylibs.append(install_name)
            dependencies.append({
                "install_name": install_name,
                "kind": DYLIB_LOAD_COMMANDS[command],
            })
        elif command == LC_ID_DYLIB:
            if command_size < 24 or dylib_id is not None:
                raise AnalysisError("Mach-O contains a truncated or duplicate LC_ID_DYLIB command.")
            dylib_id = _load_command_string(command_data, endian, 24, "dylib ID")
        elif command == LC_RPATH:
            rpaths.append(_load_command_string(command_data, endian, 12, "LC_RPATH"))
        elif command == LC_SEGMENT_64:
            if command_size < 72:
                raise AnalysisError("Mach-O LC_SEGMENT_64 command is truncated.")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, section_count, _segment_flags = struct.unpack_from(
                endian + "QQQQIIII", command_data, 24
            )
            if 72 + section_count * 80 > command_size:
                raise AnalysisError("Mach-O LC_SEGMENT_64 section table is truncated.")
            _validate_file_range(fileoff, filesize, file_size, "segment")
            if filesize > vmsize:
                raise AnalysisError("Mach-O segment file size exceeds its virtual size.")
            segment_name = command_data[8:24].split(b"\0", 1)[0].decode("utf-8", "replace")
            segments.append({
                "name": segment_name,
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
                "maxprot": maxprot,
                "initprot": initprot,
                "section_count": section_count,
            })
        elif command == LC_MAIN:
            if command_size < 24 or entry_file_offset is not None:
                raise AnalysisError("Mach-O contains a truncated or duplicate LC_MAIN command.")
            entry_file_offset, entry_stack_size = struct.unpack_from(endian + "QQ", command_data, 8)
            _validate_file_range(entry_file_offset, 1, file_size, "LC_MAIN entry point")
        elif command == LC_DYLD_CHAINED_FIXUPS or command == LC_DYLD_EXPORTS_TRIE:
            if command_size < 16:
                raise AnalysisError("Mach-O link-edit data command is truncated.")
            data_offset, data_size = struct.unpack_from(endian + "II", command_data, 8)
            label = "chained fixups" if command == LC_DYLD_CHAINED_FIXUPS else "exports trie"
            _validate_file_range(data_offset, data_size, file_size, label)
            record = {"offset_bytes": data_offset, "size_bytes": data_size}
            if command == LC_DYLD_CHAINED_FIXUPS:
                chained_fixups.append(record)
            else:
                exports_tries.append(record)
        elif command in LC_DYLD_INFO_COMMANDS:
            if command_size < 48:
                raise AnalysisError("Mach-O LC_DYLD_INFO command is truncated.")
            values = struct.unpack_from(endian + "10I", command_data, 8)
            labels = ("rebase", "bind", "weak_bind", "lazy_bind", "export")
            records: dict[str, dict[str, int]] = {}
            for index, label in enumerate(labels):
                data_offset, data_size = values[index * 2:index * 2 + 2]
                _validate_file_range(data_offset, data_size, file_size, f"dyld {label}")
                records[label] = {"offset_bytes": data_offset, "size_bytes": data_size}
            classic_dyld_info.append(records)
        command_offset += command_size

    if command_offset != command_end:
        # Some toolchains have harmless padding, but the declared command list
        # must not overrun its declared load-command region.
        if command_offset > command_end:
            raise AnalysisError("Mach-O load commands overrun their declared region.")

    serialized_segments = [
        {
            "name": segment["name"],
            "vm_address": f"0x{segment['vmaddr']:x}",
            "vm_size_bytes": segment["vmsize"],
            "file_offset_bytes": segment["fileoff"],
            "file_size_bytes": segment["filesize"],
            "max_protection": _protection_name(segment["maxprot"]),
            "initial_protection": _protection_name(segment["initprot"]),
            "section_count": segment["section_count"],
        }
        for segment in segments
    ]
    entry_point = None
    if entry_file_offset is not None:
        containing_segment = next((
            segment for segment in segments
            if segment["fileoff"] <= entry_file_offset < segment["fileoff"] + segment["filesize"]
        ), None)
        is_executable = bool(containing_segment and containing_segment["initprot"] & 4)
        entry_point = {
            "file_offset_bytes": entry_file_offset,
            "stack_size_bytes": entry_stack_size,
            "segment": containing_segment["name"] if containing_segment else None,
            "mapped": containing_segment is not None,
            "executable": is_executable,
            "vm_address": (
                f"0x{containing_segment['vmaddr'] + entry_file_offset - containing_segment['fileoff']:x}"
                if containing_segment else None
            ),
        }
    dyld_fixups = {
        "model": "chained" if chained_fixups else "classic-opcodes" if classic_dyld_info else "not-declared",
        "chained": chained_fixups,
        "classic_dyld_info": classic_dyld_info,
        "exports_trie": exports_tries,
    }

    return {
        "architecture": _cpu_name(cpu_type & 0xFFFFFFFF, cpu_subtype & 0xFFFFFFFF),
        "cpu_type": f"0x{cpu_type & 0xFFFFFFFF:x}",
        "file_type": FILE_TYPES.get(file_type, f"type {file_type}"),
        "bits": 64 if is_64 else 32,
        "platform": platform,
        "minimum_os": minimum_os,
        "sdk": sdk,
        "encrypted": any(value != 0 for value in crypt_ids) if crypt_ids else None,
        "crypt_ids": crypt_ids,
        "has_code_signature_command": has_code_signature,
        "linked_libraries": list(dict.fromkeys(dylibs)),
        "dependencies": dependencies,
        "dylib_id": dylib_id,
        "rpaths": list(dict.fromkeys(rpaths)),
        "segments": serialized_segments,
        "entry_point": entry_point,
        "dyld_fixups": dyld_fixups,
        "load_command_count": command_count,
        "flags": f"0x{flags:x}",
    }


def _decode_export_summaries(
    stream: BinaryIO,
    slice_info: dict[str, Any],
    slice_offset: int,
    budget: dict[str, int],
) -> None:
    """Decode bounded export-trie tables and attach only compact summaries."""
    starting_export_count = budget["exports"]
    fixups = slice_info.get("dyld_fixups") or {}
    ranges: dict[tuple[int, int], list[str]] = {}
    for record in fixups.get("exports_trie", []):
        key = (record.get("offset_bytes", 0), record.get("size_bytes", 0))
        if key[1]:
            ranges.setdefault(key, []).append("LC_DYLD_EXPORTS_TRIE")
    for record in fixups.get("classic_dyld_info", []):
        exported = record.get("export", {})
        key = (exported.get("offset_bytes", 0), exported.get("size_bytes", 0))
        if key[1]:
            ranges.setdefault(key, []).append("LC_DYLD_INFO.export")

    tables: list[dict[str, Any]] = []
    for (offset, size), sources in sorted(ranges.items()):
        if len(tables) >= MAX_EXPORT_TABLES_PER_MACHO:
            tables.append({"error": f"Additional export tables omitted after the {MAX_EXPORT_TABLES_PER_MACHO}-table limit."})
            break
        table: dict[str, Any] = {
            "sources": list(dict.fromkeys(sources)),
            "offset_bytes": offset,
            "size_bytes": size,
        }
        tables.append(table)
        if size > MAX_EXPORT_TRIE_BYTES:
            table["error"] = f"Export trie exceeds the {MAX_EXPORT_TRIE_BYTES}-byte per-table limit."
            continue
        if budget["bytes"] + size > MAX_EXPORT_BYTES_PER_MACHO:
            table["error"] = f"Export data exceeds the {MAX_EXPORT_BYTES_PER_MACHO}-byte per-image limit."
            continue
        if budget["exports"] >= MAX_EXPORTS:
            table["error"] = f"Export count exceeds the {MAX_EXPORTS}-symbol per-image limit."
            continue
        try:
            stream.seek(slice_offset + offset)
            payload = stream.read(size)
            if not isinstance(payload, bytes) or len(payload) != size:
                raise OSError("export trie could not be read completely from the Mach-O image")
            budget["bytes"] += size
            exports = decode_exports_trie(payload, max_exports=MAX_EXPORTS - budget["exports"])
            budget["exports"] += len(exports)
            table["export_count"] = len(exports)
            table["sample_names"] = [item["name"] for item in exports[:MAX_EXPORT_SAMPLE_NAMES]]
            table["sample_truncated"] = len(exports) > MAX_EXPORT_SAMPLE_NAMES
        except (ExportTrieError, OSError, ValueError, AttributeError) as exc:
            table["error"] = str(exc)

    fixups["export_tables"] = tables
    fixups["decoded_export_count"] = budget["exports"] - starting_export_count
    fixups["export_decode_complete"] = all("error" not in item for item in tables)
    slice_info["dyld_fixups"] = fixups


def inspect_macho(stream: BinaryIO, file_size: int) -> dict[str, Any]:
    """Inspect thin or universal Mach-O headers from an already-open archive member."""
    prefix = stream.read(min(file_size, MAX_BINARY_PREFIX_BYTES))
    if len(prefix) < 4:
        raise AnalysisError("Executable is empty or truncated.")

    fat_formats = {
        b"\xca\xfe\xba\xbe": (">", False),
        b"\xbe\xba\xfe\xca": ("<", False),
        b"\xca\xfe\xba\xbf": (">", True),
        b"\xbf\xba\xfe\xca": ("<", True),
    }
    if prefix[:4] not in fat_formats:
        thin = _parse_thin_macho(prefix, file_size)
        _decode_export_summaries(stream, thin, 0, {"bytes": 0, "exports": 0})
        return {"format": "Mach-O", "architectures": [thin], "universal": False}

    endian, fat_64 = fat_formats[prefix[:4]]
    if len(prefix) < 8:
        raise AnalysisError("Universal Mach-O header is truncated.")
    slice_count = struct.unpack_from(endian + "I", prefix, 4)[0]
    if not 1 <= slice_count <= 32:
        raise AnalysisError("Universal Mach-O declares an invalid number of slices.")
    record_size = 32 if fat_64 else 20
    table_end = 8 + slice_count * record_size
    if table_end > len(prefix):
        raise AnalysisError("Universal Mach-O architecture table is truncated.")

    slices: list[dict[str, Any]] = []
    export_budget = {"bytes": 0, "exports": 0}
    for index in range(slice_count):
        offset = 8 + index * record_size
        if fat_64:
            cpu_type, cpu_subtype, slice_offset, slice_size, _align, _reserved = struct.unpack_from(
                endian + "IIQQII", prefix, offset
            )
        else:
            cpu_type, cpu_subtype, slice_offset, slice_size, _align = struct.unpack_from(
                endian + "IIIII", prefix, offset
            )
        if slice_size == 0 or slice_offset + slice_size > file_size:
            raise AnalysisError("Universal Mach-O contains a slice outside the file.")
        if slice_offset + min(slice_size, 4) > len(prefix):
            raise AnalysisError("A universal Mach-O slice header is outside the inspected prefix.")
        slice_header = _parse_thin_macho(prefix[slice_offset:slice_offset + min(slice_size, len(prefix) - slice_offset)], slice_size)
        # The architecture table is authoritative if an unusual subtype name is encountered.
        if slice_header.get("architecture", "").startswith("CPU type"):
            slice_header["architecture"] = _cpu_name(cpu_type, cpu_subtype)
        _decode_export_summaries(stream, slice_header, slice_offset, export_budget)
        slices.append(slice_header)

    return {"format": "Universal Mach-O", "architectures": slices, "universal": True}


def _safe_plist(archive: zipfile.ZipFile, info: zipfile.ZipInfo, duplicates: set[str]) -> dict[str, Any]:
    if info.filename in duplicates:
        raise AnalysisError(f"IPA contains duplicate archive entries for {info.filename!r}.")
    if info.file_size > MAX_PLIST_BYTES:
        raise AnalysisError(f"Plist is larger than the {MAX_PLIST_BYTES // (1024 * 1024)} MiB safety limit.")
    try:
        with archive.open(info, "r") as source:
            payload = source.read(MAX_PLIST_BYTES + 1)
        if len(payload) > MAX_PLIST_BYTES:
            raise AnalysisError("Plist exceeds the configured safety limit.")
        parsed = plistlib.loads(payload)
    except (plistlib.InvalidFileException, OSError, RuntimeError, zipfile.BadZipFile) as exc:
        raise AnalysisError(f"Could not read an IPA property list: {exc}") from exc
    if not isinstance(parsed, dict):
        raise AnalysisError("Expected a dictionary in an IPA property list.")
    return parsed


def _member_map(infos: list[zipfile.ZipInfo]) -> tuple[dict[str, zipfile.ZipInfo], set[str]]:
    result: dict[str, zipfile.ZipInfo] = {}
    duplicates: set[str] = set()
    for info in infos:
        name = info.filename
        if name in result:
            duplicates.add(name)
        result[name] = info
    return result, duplicates


def _validate_archive(infos: list[zipfile.ZipInfo]) -> None:
    """Reject hostile ZIP metadata before following any archive paths or data."""
    if len(infos) > MAX_ARCHIVE_MEMBERS:
        raise AnalysisError(f"IPA contains more than {MAX_ARCHIVE_MEMBERS} archive entries.")
    expanded_total = 0
    for info in infos:
        name = info.filename
        unix_mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(unix_mode):
            raise AnalysisError("IPA contains a symbolic-link archive entry.")
        encoded_name = name.encode("utf-8", "surrogatepass")
        if (
            not name
            or len(encoded_name) > MAX_ARCHIVE_PATH_BYTES
            or name.startswith("/")
            or "\\" in name
            or "\x00" in name
            or (len(name) >= 2 and name[1] == ":")
        ):
            raise AnalysisError("IPA contains an unsafe or overlong archive path.")
        raw_parts = name.split("/")
        if info.is_dir() and raw_parts[-1] == "":
            raw_parts.pop()
        if (
            not raw_parts
            or len(raw_parts) > MAX_ARCHIVE_PATH_PARTS
            or any(part in ("", ".", "..") for part in raw_parts)
            or any(len(part.encode("utf-8", "surrogatepass")) > MAX_ARCHIVE_COMPONENT_BYTES for part in raw_parts)
        ):
            raise AnalysisError("IPA contains an unsafe or over-deep archive path.")
        if info.file_size < 0 or info.compress_size < 0:
            raise AnalysisError("IPA contains an archive entry with an invalid size.")
        if info.file_size > MAX_ARCHIVE_ENTRY_BYTES:
            raise AnalysisError(f"IPA contains an entry larger than {MAX_ARCHIVE_ENTRY_BYTES // (1024 * 1024)} MiB.")
        expanded_total += info.file_size
        if expanded_total > MAX_ARCHIVE_EXPANDED_BYTES:
            raise AnalysisError(
                f"IPA expands beyond the {MAX_ARCHIVE_EXPANDED_BYTES // (1024 * 1024)} MiB total safety limit."
            )
        if info.file_size > 16 * 1024 * 1024 and (
            info.compress_size == 0 or info.file_size > info.compress_size * MAX_COMPRESSION_RATIO
        ):
            raise AnalysisError(
                f"IPA contains an entry with a compression ratio above the {MAX_COMPRESSION_RATIO}:1 safety limit."
            )


def _string_value(mapping: dict[str, Any], key: str) -> str | None:
    value = mapping.get(key)
    return value if isinstance(value, str) and value.strip() else None


def _bundle_roots(app_root: str, names: list[str]) -> list[str]:
    roots: set[str] = {app_root}
    prefix = app_root + "/"
    for name in names:
        if not name.startswith(prefix) or not name.endswith("/Info.plist"):
            continue
        candidate = name[:-len("/Info.plist")]
        last = candidate.rsplit("/", 1)[-1]
        if last.endswith((".app", ".appex", ".framework", ".xpc")):
            roots.add(candidate)
    ordered = [app_root] + sorted(roots - {app_root})
    return ordered[:MAX_BUNDLES]


def _inspect_bundle(
    archive: zipfile.ZipFile,
    members: dict[str, zipfile.ZipInfo],
    duplicates: set[str],
    bundle_root: str,
) -> dict[str, Any]:
    plist_path = bundle_root + "/Info.plist"
    plist_info = members.get(plist_path)
    if plist_info is None:
        return {"bundle_path": bundle_root, "error": "Info.plist not found"}
    metadata = _safe_plist(archive, plist_info, duplicates)
    executable = _string_value(metadata, "CFBundleExecutable")
    base: dict[str, Any] = {
        "bundle_path": bundle_root,
        "display_name": _string_value(metadata, "CFBundleDisplayName") or _string_value(metadata, "CFBundleName"),
        "bundle_identifier": _string_value(metadata, "CFBundleIdentifier"),
        "package_type": _string_value(metadata, "CFBundlePackageType"),
        "bundle_version": _string_value(metadata, "CFBundleVersion"),
        "short_version": _string_value(metadata, "CFBundleShortVersionString"),
        "minimum_os_from_plist": _string_value(metadata, "MinimumOSVersion"),
        "executable_name": executable,
        "executable_path": None,
        "binary": None,
    }
    if executable:
        # Apple bundle executable names are leaf names. Never allow a plist to
        # make this inspector traverse arbitrary archive paths.
        if PurePosixPath(executable).name != executable or executable in (".", "..") or "\\" in executable:
            base["binary_error"] = "Unsafe executable path in Info.plist; not inspected."
        else:
            executable_path = bundle_root + "/" + executable
            base["executable_path"] = executable_path
            binary_info = members.get(executable_path)
            if executable_path in duplicates:
                base["binary_error"] = "Duplicate archive path; executable was not inspected."
            elif binary_info is None:
                base["binary_error"] = "Executable named by Info.plist was not found."
            elif binary_info.file_size > MAX_IPA_BYTES:
                base["binary_error"] = "Executable exceeds the inspection size limit."
            else:
                try:
                    with archive.open(binary_info, "r") as source:
                        base["binary"] = inspect_macho(source, binary_info.file_size)
                    base["binary_size_bytes"] = binary_info.file_size
                except (AnalysisError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
                    base["binary_error"] = str(exc)
    return base


def _inspect_loose_dynamic_libraries(
    archive: zipfile.ZipFile,
    members: dict[str, zipfile.ZipInfo],
    duplicates: set[str],
    app_root: str,
    known_paths: set[str],
) -> tuple[list[dict[str, Any]], int]:
    """Inspect standalone .dylib entries without extracting them from the IPA."""
    prefix = app_root + "/"
    paths = [
        name for name in sorted(members)
        if name.startswith(prefix) and name.endswith(".dylib") and name not in known_paths
    ]
    result: list[dict[str, Any]] = []
    omitted = max(0, len(paths) - MAX_DYNAMIC_LIBRARIES)
    for path in paths[:MAX_DYNAMIC_LIBRARIES]:
        item: dict[str, Any] = {
            "bundle_path": posixpath.dirname(path),
            "display_name": posixpath.basename(path),
            "executable_name": posixpath.basename(path),
            "executable_path": path,
            "binary": None,
        }
        info = members[path]
        if path in duplicates:
            item["binary_error"] = "Duplicate archive path; binary was not inspected."
        elif info.file_size > MAX_IPA_BYTES:
            item["binary_error"] = "Dylib exceeds the inspection size limit."
        else:
            try:
                with archive.open(info, "r") as source:
                    item["binary"] = inspect_macho(source, info.file_size)
                item["binary_size_bytes"] = info.file_size
            except (AnalysisError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
                item["binary_error"] = str(exc)
        result.append(item)
    return result, omitted


def _build_dependency_graph(
    architectures: list[dict[str, Any]],
    executable_path: str | None,
    app_root: str,
    members: dict[str, zipfile.ZipInfo],
    binary_inventory: list[dict[str, Any]],
    duplicates: set[str],
) -> dict[str, Any]:
    """Build a bounded, read-only dependency graph from the main executable."""
    return resolve_dependency_graph(
        architectures,
        executable_path,
        app_root,
        members,
        binary_inventory,
        duplicates,
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_stream(source: BinaryIO) -> str:
    digest = hashlib.sha256()
    original_position = source.tell()
    try:
        source.seek(0)
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    finally:
        source.seek(original_position)
    return digest.hexdigest()


def _stage_supported_dylib(
    archive: zipfile.ZipFile,
    members: dict[str, zipfile.ZipInfo],
    duplicates: set[str],
    app_root: str,
    main_binary: dict[str, Any],
    binary_inventory: list[dict[str, Any]],
    target: BinaryIO,
) -> dict[str, Any] | None:
    """Copy only the single constrained in-bundle dylib selected by the main image."""
    main_slices = main_binary.get("architectures") or []
    if len(main_slices) != 1 or main_slices[0].get("architecture") != "arm64":
        raise AnalysisError("Dylib staging accepts only a thin ARM64 main executable.")
    main_slice = main_slices[0]
    dependencies = main_slice.get("dependencies") or []
    if not dependencies:
        return None
    if len(dependencies) != 1 or dependencies[0].get("kind") != "load":
        raise AnalysisError("Dylib staging accepts exactly one regular LC_LOAD_DYLIB dependency.")
    install_name = dependencies[0].get("install_name")
    rpaths = main_slice.get("rpaths") or []
    if rpaths != ["@executable_path/Frameworks"]:
        raise AnalysisError("The single dylib requires exactly @executable_path/Frameworks as its run path.")
    prefix = "@rpath/"
    if not isinstance(install_name, str) or not install_name.startswith(prefix):
        raise AnalysisError("The single dylib dependency must use the @rpath install-name form.")
    filename = install_name[len(prefix):]
    if (
        not filename.startswith("lib")
        or not filename.endswith(".dylib")
        or PurePosixPath(filename).name != filename
        or filename in (".", "..")
        or "\\" in filename
        or "\x00" in filename
    ):
        raise AnalysisError("The dylib install name must identify one safe lib*.dylib filename.")

    expected_path = f"{app_root}/Frameworks/{filename}"
    if expected_path in duplicates:
        raise AnalysisError("The expected bundled dylib path is duplicated in the IPA.")
    info = members.get(expected_path)
    if info is None:
        raise AnalysisError("The single dylib dependency is missing from the expected app Frameworks path.")
    if info.file_size <= 0 or info.file_size > MAX_ARCHIVE_ENTRY_BYTES:
        raise AnalysisError("The bundled dylib is empty or exceeds the archive-entry size limit.")

    matching_inventory = [item for item in binary_inventory if item.get("executable_path") == expected_path]
    if len(matching_inventory) != 1:
        raise AnalysisError("The expected bundled dylib could not be uniquely inspected.")
    binary = matching_inventory[0].get("binary")
    slices = binary.get("architectures") if isinstance(binary, dict) else None
    if (
        not isinstance(binary, dict)
        or binary.get("format") != "Mach-O"
        or binary.get("universal") is True
        or not isinstance(slices, list)
        or len(slices) != 1
    ):
        raise AnalysisError("The bundled dependency must be one thin Mach-O image.")
    dylib_slice = slices[0]
    if (
        dylib_slice.get("architecture") != "arm64"
        or dylib_slice.get("bits") != 64
        or dylib_slice.get("file_type") != "dylib"
        or dylib_slice.get("platform") not in ("iOS", "iOS (legacy version command)")
        or dylib_slice.get("encrypted") is True
        or dylib_slice.get("dylib_id") != install_name
        or dylib_slice.get("dependencies")
    ):
        raise AnalysisError("The bundled MH_DYLIB must be unencrypted device-arm64 with the matching install ID and no dependencies.")
    fixups = main_slice.get("dyld_fixups") or {}
    if len(fixups.get("chained", [])) != 1 or not fixups["chained"][0].get("size_bytes", 0):
        raise AnalysisError("The single-dylib path requires one non-empty chained-fixups command.")
    if any(
        record.get(kind, {}).get("size_bytes", 0)
        for record in fixups.get("classic_dyld_info", [])
        for kind in ("rebase", "bind", "weak_bind", "lazy_bind")
    ):
        raise AnalysisError("Classic dyld streams are not supported for the single-dylib path.")

    dylib_paths = {
        item.get("executable_path")
        for item in binary_inventory
        for item_slice in ((item.get("binary") or {}).get("architectures") or [])
        if item_slice.get("file_type") == "dylib"
    }
    if dylib_paths != {expected_path}:
        raise AnalysisError("The supported IPA must contain exactly one inspected MH_DYLIB image.")

    digest = hashlib.sha256()
    written = 0
    with archive.open(info, "r") as source:
        while True:
            block = source.read(64 * 1024)
            if not block:
                break
            written += len(block)
            if written > MAX_ARCHIVE_ENTRY_BYTES or written > info.file_size:
                raise AnalysisError("The decompressed dylib exceeds its declared safety limit.")
            target.write(block)
            digest.update(block)
    if written != info.file_size:
        raise AnalysisError("The bundled dylib was truncated while reading the IPA.")
    target.flush()
    return {
        "path": expected_path,
        "install_name": install_name,
        "architecture": "arm64",
        "size_bytes": written,
        "sha256": digest.hexdigest(),
        "staging_scope": "one thin device-arm64 MH_DYLIB; the native helper must still validate the ordinal-1 regular export",
    }
def _to_jsonable(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _to_jsonable(item) for key, item in value.items() if isinstance(key, (str, int, float, bool))}
    return str(value)


def analyze_ipa(
    path: str | os.PathLike[str] | BinaryIO,
    display_filename: str | None = None,
    extract_main_to: BinaryIO | None = None,
    extract_dylib_to: BinaryIO | None = None,
) -> dict[str, Any]:
    """Inspect an IPA and optionally stream its main image and one permitted dylib to worker-owned fds."""
    is_stream = hasattr(path, "read") and hasattr(path, "seek")
    ipa_path = None if is_stream else Path(path)
    archive_source: Any = path if is_stream else ipa_path
    if is_stream:
        try:
            original_position = path.tell()
            path.seek(0, os.SEEK_END)
            file_size = path.tell()
            path.seek(original_position)
            input_name = display_filename or PurePosixPath(
                str(getattr(path, "name", "upload.ipa")).replace("\\", "/")
            ).name
        except (AttributeError, OSError, ValueError) as exc:
            raise AnalysisError(f"Cannot access the IPA input stream: {exc}") from exc
    else:
        try:
            file_size = ipa_path.stat().st_size
            input_name = display_filename or ipa_path.name
        except OSError as exc:
            raise AnalysisError(f"Cannot access the IPA file: {exc}") from exc
    if file_size <= 0:
        raise AnalysisError("The selected file is empty.")
    if file_size > MAX_IPA_BYTES:
        raise AnalysisError(f"IPA is larger than the {MAX_IPA_BYTES // (1024 * 1024)} MiB safety limit.")

    try:
        with zipfile.ZipFile(archive_source, "r") as archive:
            infos = archive.infolist()
            _validate_archive(infos)
            members, duplicates = _member_map(infos)
            app_plists = []
            for info in infos:
                parts = PurePosixPath(info.filename).parts
                if (
                    len(parts) == 3
                    and parts[0] == "Payload"
                    and parts[1].endswith(".app")
                    and parts[2] == "Info.plist"
                ):
                    app_plists.append(info)
            if not app_plists:
                raise AnalysisError("No Payload/<App>.app/Info.plist was found. This may not be an iOS app IPA.")
            if len(app_plists) > 32:
                raise AnalysisError("IPA contains an unreasonable number of top-level app bundles.")

            roots_and_plists: list[tuple[str, dict[str, Any]]] = []
            for info in app_plists:
                metadata = _safe_plist(archive, info, duplicates)
                roots_and_plists.append((info.filename[:-len("/Info.plist")], metadata))
            main_index = next(
                (index for index, (_root, metadata) in enumerate(roots_and_plists)
                 if metadata.get("CFBundlePackageType") == "APPL"),
                0,
            )
            app_root, app_metadata = roots_and_plists[main_index]
            bundle_roots = _bundle_roots(app_root, list(members))
            bundles = [
                _inspect_bundle(archive, members, duplicates, root)
                for root in bundle_roots
            ]
            if not bundles:
                raise AnalysisError("Could not inspect the main app bundle.")
            known_paths = {
                bundle.get("executable_path")
                for bundle in bundles
                if bundle.get("executable_path")
            }
            loose_dylibs, omitted_dylibs = _inspect_loose_dynamic_libraries(
                archive, members, duplicates, app_root, known_paths
            )
            binary_inventory = bundles + loose_dylibs

            app_binary = bundles[0].get("binary")
            binary_slices = app_binary.get("architectures", []) if isinstance(app_binary, dict) else []
            architectures = list(dict.fromkeys(
                item.get("architecture") for item in binary_slices if item.get("architecture")
            ))
            platforms = list(dict.fromkeys(
                item.get("platform") for item in binary_slices if item.get("platform")
            ))
            minimum_os = next((item.get("minimum_os") for item in binary_slices if item.get("minimum_os")), None)
            linked_libraries = list(dict.fromkeys(
                library
                for bundle in binary_inventory
                for slice_info in (bundle.get("binary") or {}).get("architectures", [])
                for library in slice_info.get("linked_libraries", [])
            ))
            encrypted_values = [
                slice_info.get("encrypted")
                for bundle in binary_inventory
                for slice_info in (bundle.get("binary") or {}).get("architectures", [])
                if slice_info.get("encrypted") is not None
            ]
            main_encrypted = [item.get("encrypted") for item in binary_slices if item.get("encrypted") is not None]
            main_rpaths = list(dict.fromkeys(
                rpath for item in binary_slices for rpath in item.get("rpaths", [])
            ))
            dependency_resolution = _build_dependency_graph(
                binary_slices,
                bundles[0].get("executable_path"),
                app_root,
                members,
                binary_inventory,
                duplicates,
            )
            app_root_prefix = app_root + "/"
            has_profile = any(
                name.startswith(app_root_prefix) and name.endswith("/embedded.mobileprovision")
                for name in members
            )
            app_id = _string_value(app_metadata, "CFBundleIdentifier")
            app_name = (
                _string_value(app_metadata, "CFBundleDisplayName")
                or _string_value(app_metadata, "CFBundleName")
                or app_root.rsplit("/", 1)[-1][:-4]
            )
            app = {
                "display_name": app_name,
                "bundle_identifier": app_id,
                "short_version": _string_value(app_metadata, "CFBundleShortVersionString"),
                "bundle_version": _string_value(app_metadata, "CFBundleVersion"),
                "minimum_os": minimum_os or _string_value(app_metadata, "MinimumOSVersion"),
                "package_type": _string_value(app_metadata, "CFBundlePackageType"),
                "executable": _string_value(app_metadata, "CFBundleExecutable"),
            }
            extension_count = sum(
                1 for bundle in bundles if bundle.get("bundle_path", "").endswith(".appex")
            )
            framework_count = sum(
                1 for bundle in bundles if bundle.get("bundle_path", "").endswith(".framework")
            )
            report = {
                "schema_version": 1,
                "file": {
                    "name": input_name,
                    "size_bytes": file_size,
                    "sha256": _sha256_stream(path) if is_stream else _sha256(ipa_path),
                },
                "app": app,
                "main_executable": {
                    "format": app_binary.get("format") if isinstance(app_binary, dict) else None,
                    "architectures": architectures,
                    "platforms": platforms,
                    "minimum_os": app["minimum_os"],
                    "encrypted": (any(value is True for value in main_encrypted) if main_encrypted else None),
                    "encryption_slice_count": len(main_encrypted),
                    "code_signature_load_command": any(
                        item.get("has_code_signature_command") for item in binary_slices
                    ),
                    "run_paths": main_rpaths,
                    "load_metadata": [
                        {
                            "architecture": item.get("architecture"),
                            "segments": item.get("segments", []),
                            "entry_point": item.get("entry_point"),
                            "dyld_fixups": item.get("dyld_fixups"),
                        }
                        for item in binary_slices
                    ],
                    "size_bytes": bundles[0].get("binary_size_bytes"),
                    "error": bundles[0].get("binary_error"),
                },
                "components": {
                    "bundle_count_inspected": len(bundles),
                    "extensions": extension_count,
                    "frameworks": framework_count,
                    "embedded_provisioning_profile": has_profile,
                    "bundle_details": bundles,
                    "standalone_dynamic_libraries_inspected": len(loose_dylibs),
                    "standalone_dynamic_libraries_omitted": omitted_dylibs,
                    "linked_libraries": linked_libraries[:100],
                    "linked_library_count": len(linked_libraries),
                    "dependency_resolution": dependency_resolution,
                    "any_inspected_binary_encrypted": any(value is True for value in encrypted_values) if encrypted_values else None,
                },
                "execution_assessment": {
                    "can_launch_as_linux_app": False,
                    "verdict": "No general iOS runtime — only a narrow Mach-O entry subset can run on Linux/AArch64.",
                    "reason": (
                        "An iOS app is a Mach-O program built for Apple's Darwin/iOS runtime. "
                        "An ARM64 CPU match does not provide iOS system frameworks such as UIKit, "
                        "Apple's process services, or iOS signing/runtime behavior. A separate "
                        "experimental runner can call LC_MAIN only for a thin, unencrypted ARM64 "
                        "device-iOS executable with no dynamic dependency or one explicitly staged "
                        "MH_DYLIB subset. It is not a full iOS runtime and does not display a normal app UI."
                    ),
                    "next_step": (
                        "Use Run supported app only for its constrained dependency-free subset on Linux/AArch64. "
                        "Typical iOS apps need Darwin services, a dyld-compatible loader, Apple runtime "
                        "libraries, UIKit, and a much larger compatibility layer."
                    ),
                },
            }
            if extract_main_to is not None:
                executable_path = bundles[0].get("executable_path")
                executable_info = members.get(executable_path) if isinstance(executable_path, str) else None
                if executable_info is None or executable_path in duplicates:
                    raise AnalysisError("The main app executable is missing or duplicated in the IPA.")
                if executable_info.file_size <= 0 or executable_info.file_size > MAX_ARCHIVE_ENTRY_BYTES:
                    raise AnalysisError("The main app executable is empty or exceeds the worker extraction limit.")
                written = 0
                with archive.open(executable_info, "r") as source:
                    while True:
                        block = source.read(64 * 1024)
                        if not block:
                            break
                        written += len(block)
                        if written > MAX_ARCHIVE_ENTRY_BYTES or written > executable_info.file_size:
                            raise AnalysisError("The decompressed executable exceeds its declared safety limit.")
                        extract_main_to.write(block)
                if written != executable_info.file_size:
                    raise AnalysisError("The app executable was truncated while reading the IPA.")
                extract_main_to.flush()
            if extract_dylib_to is not None:
                extract_dylib_to.seek(0)
                extract_dylib_to.truncate(0)
                staged_dylib = _stage_supported_dylib(
                    archive,
                    members,
                    duplicates,
                    app_root,
                    app_binary if isinstance(app_binary, dict) else {},
                    binary_inventory,
                    extract_dylib_to,
                )
                report["execution_artifacts"] = {"dylib": staged_dylib}
            return report
    except AnalysisError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, RuntimeError) as exc:
        raise AnalysisError(f"Could not read IPA archive: {exc}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only IPA and Mach-O header inspector")
    parser.add_argument("ipa", help="path to the IPA file to inspect")
    args = parser.parse_args()
    try:
        report = analyze_ipa(args.ipa)
    except AnalysisError as exc:
        parser.exit(2, f"Error: {exc}\n")
    print(json.dumps(_to_jsonable(report), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
