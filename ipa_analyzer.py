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
import plistlib
import struct
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

MAX_IPA_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 50_000
MAX_PLIST_BYTES = 8 * 1024 * 1024
MAX_BUNDLES = 128
MAX_BINARY_PREFIX_BYTES = 4 * 1024 * 1024
MAX_MACHO_COMMANDS = 8_192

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
        elif command in DYLIB_LOAD_COMMANDS and command_size >= 24:
            name_offset = struct.unpack_from(endian + "I", command_data, 8)[0]
            if 0 < name_offset < command_size:
                raw_name = command_data[name_offset:].split(b"\0", 1)[0]
                if raw_name:
                    dylibs.append(raw_name.decode("utf-8", "replace"))
        command_offset += command_size

    if command_offset != command_end:
        # Some toolchains have harmless padding, but the declared command list
        # must not overrun its declared load-command region.
        if command_offset > command_end:
            raise AnalysisError("Mach-O load commands overrun their declared region.")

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
        "load_command_count": command_count,
        "flags": f"0x{flags:x}",
    }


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
        "binary": None,
    }
    if executable:
        # Apple bundle executable names are leaf names. Never allow a plist to
        # make this inspector traverse arbitrary archive paths.
        if PurePosixPath(executable).name != executable or executable in (".", "..") or "\\" in executable:
            base["binary_error"] = "Unsafe executable path in Info.plist; not inspected."
        else:
            executable_path = bundle_root + "/" + executable
            binary_info = members.get(executable_path)
            if binary_info is None:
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


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _to_jsonable(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _to_jsonable(item) for key, item in value.items() if isinstance(key, (str, int, float, bool))}
    return str(value)


def analyze_ipa(path: str | os.PathLike[str], display_filename: str | None = None) -> dict[str, Any]:
    """Return a JSON-safe report for an IPA without extracting or executing it."""
    ipa_path = Path(path)
    try:
        file_size = ipa_path.stat().st_size
    except OSError as exc:
        raise AnalysisError(f"Cannot access the IPA file: {exc}") from exc
    if file_size <= 0:
        raise AnalysisError("The selected file is empty.")
    if file_size > MAX_IPA_BYTES:
        raise AnalysisError(f"IPA is larger than the {MAX_IPA_BYTES // (1024 * 1024)} MiB safety limit.")

    try:
        with zipfile.ZipFile(ipa_path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise AnalysisError(f"IPA contains more than {MAX_ARCHIVE_MEMBERS} archive entries.")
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
                for bundle in bundles
                for slice_info in (bundle.get("binary") or {}).get("architectures", [])
                for library in slice_info.get("linked_libraries", [])
            ))
            encrypted_values = [
                slice_info.get("encrypted")
                for bundle in bundles
                for slice_info in (bundle.get("binary") or {}).get("architectures", [])
                if slice_info.get("encrypted") is not None
            ]
            main_encrypted = [item.get("encrypted") for item in binary_slices if item.get("encrypted") is not None]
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
            return {
                "schema_version": 1,
                "file": {
                    "name": display_filename or ipa_path.name,
                    "size_bytes": file_size,
                    "sha256": _sha256(ipa_path),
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
                    "size_bytes": bundles[0].get("binary_size_bytes"),
                    "error": bundles[0].get("binary_error"),
                },
                "components": {
                    "bundle_count_inspected": len(bundles),
                    "extensions": extension_count,
                    "frameworks": framework_count,
                    "embedded_provisioning_profile": has_profile,
                    "bundle_details": bundles,
                    "linked_libraries": linked_libraries[:100],
                    "linked_library_count": len(linked_libraries),
                    "any_inspected_binary_encrypted": any(value is True for value in encrypted_values) if encrypted_values else None,
                },
                "execution_assessment": {
                    "can_launch_as_linux_app": False,
                    "verdict": "Inspection only — this IPA is not launchable on Linux as-is.",
                    "reason": (
                        "An iOS app is a Mach-O program built for Apple's Darwin/iOS runtime. "
                        "An ARM64 CPU match does not provide iOS system frameworks such as UIKit, "
                        "Apple's process services, or iOS signing/runtime behavior. This tool does "
                        "not emulate iOS and never executes the app."
                    ),
                    "next_step": (
                        "Use this report to check the target app's architecture, encryption, minimum OS, "
                        "and bundled components; a real iOS runtime or a purpose-built compatibility "
                        "layer would still be required to launch it."
                    ),
                },
            }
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
