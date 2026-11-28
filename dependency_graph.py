#!/usr/bin/env python3
"""Bounded static reconstruction of bundled Mach-O dependency paths in an IPA.

This module does not load code, resolve symbols, model dyld's full runpath stack,
or declare an app executable. It follows inspected bundled MH_DYLIB images for
reporting only; Apple system libraries are classified by path, not inspected.
"""
from __future__ import annotations

import posixpath
from collections import deque
from typing import Any

MAX_GRAPH_IMAGES = 256
MAX_GRAPH_EDGES = 1_000
SYSTEM_LIBRARY_PREFIXES = ("/System/Library/", "/usr/lib/")


def _is_system_library(path: str) -> bool:
    return any(path.startswith(prefix) for prefix in SYSTEM_LIBRARY_PREFIXES)


def _inside_app(path: str, app_root: str) -> bool:
    return path == app_root or path.startswith(app_root.rstrip("/") + "/")


def _expand_path(path: str, loader_dir: str, executable_dir: str) -> str | None:
    if not isinstance(path, str) or not path or "\\" in path or "\0" in path:
        return None
    for macro, base in (("@loader_path", loader_dir), ("@executable_path", executable_dir)):
        if path == macro:
            return base
        if path.startswith(macro + "/"):
            return posixpath.join(base, path[len(macro) + 1:])
    if path.startswith("@"):
        return None
    return path


def _normalize(path: str) -> str | None:
    if not path or "\\" in path or "\0" in path:
        return None
    return posixpath.normpath(path)


def _lookup_candidate(candidate: str, app_root: str, members: dict[str, Any],
                      duplicates: set[str]) -> tuple[str, str] | None:
    normalized = _normalize(candidate)
    if normalized is None:
        return None
    if _is_system_library(normalized):
        return "system", normalized
    if not _inside_app(normalized, app_root):
        return None
    if normalized in duplicates:
        return "ambiguous", normalized
    if normalized in members:
        return "bundled", normalized
    return None


def _expanded_rpaths(slice_info: dict[str, Any], image_path: str,
                     executable_dir: str, inherited: tuple[str, ...],
                     app_root: str) -> tuple[str, ...]:
    loader_dir = posixpath.dirname(image_path)
    own: list[str] = []
    for raw in slice_info.get("rpaths", []):
        expanded = _expand_path(raw, loader_dir, executable_dir)
        if expanded is None:
            continue
        normalized = _normalize(expanded)
        if normalized is None:
            continue
        if normalized.startswith("/"):
            # Absolute run paths are kept for recognizing system-library paths;
            # the candidate lookup below never opens arbitrary host files.
            own.append(normalized)
        elif _inside_app(normalized, app_root):
            own.append(normalized)
    return tuple(dict.fromkeys((*own, *inherited)))


def _resolve_install_name(install_name: str, loader_dir: str,
                          executable_dir: str, rpaths: tuple[str, ...],
                          app_root: str, members: dict[str, Any],
                          duplicates: set[str]) -> tuple[str, str | None, list[str]]:
    candidates: list[str] = []
    if not isinstance(install_name, str) or not install_name or "\\" in install_name or "\0" in install_name:
        return "unresolved", None, candidates

    if install_name.startswith("/"):
        candidates.append(install_name)
    elif install_name.startswith("@rpath/"):
        suffix = install_name[len("@rpath/"):]
        if not suffix or suffix.startswith("/"):
            return "unresolved", None, candidates
        candidates.extend(posixpath.join(rpath, suffix) for rpath in rpaths)
    elif install_name == "@rpath":
        return "unresolved", None, candidates
    elif install_name.startswith(("@loader_path", "@executable_path")):
        expanded = _expand_path(install_name, loader_dir, executable_dir)
        if expanded is not None:
            candidates.append(expanded)
    else:
        return "unresolved", None, candidates

    for candidate in candidates:
        match = _lookup_candidate(candidate, app_root, members, duplicates)
        if match is not None:
            return match[0], match[1], candidates
    return "unresolved", None, candidates


def resolve_dependency_graph(
    architectures: list[dict[str, Any]],
    executable_path: str | None,
    app_root: str,
    members: dict[str, Any],
    binaries: list[dict[str, Any]],
    duplicates: set[str],
) -> dict[str, Any]:
    """Return a bounded, read-only graph of the IPA's inspected Mach-O images.

    The graph starts at each main executable slice and recursively follows a
    bundled target only when its matching slice was inspected as MH_DYLIB. It
    resolves absolute system paths and ``@loader_path``, ``@executable_path``
    and a bounded inherited ``@rpath`` search rooted inside the app bundle.
    """
    empty_counts = {status: 0 for status in ("bundled", "system", "unresolved", "ambiguous")}
    if not isinstance(executable_path, str) or not executable_path:
        return {
            "scope": "No main executable path was available; no dependency graph was built.",
            "counts": empty_counts,
            "total": 0,
            "truncated": False,
            "nodes": [],
            "entries": [],
            "rpath_context_conflict": False,
        }

    inventory: dict[str, dict[str, Any]] = {}
    for item in binaries:
        path = item.get("executable_path")
        if isinstance(path, str) and path and path not in inventory:
            inventory[path] = item

    executable_dir = posixpath.dirname(executable_path)
    counts = dict(empty_counts)
    entries: list[dict[str, Any]] = []
    nodes: list[dict[str, Any]] = []
    node_keys: set[tuple[str, str]] = set()
    truncated = False
    rpath_context_conflict = False
    total = 0

    for root_slice in architectures:
        architecture = root_slice.get("architecture")
        if not isinstance(architecture, str) or not architecture:
            continue
        queue = deque([(executable_path, root_slice, 0, (executable_path,), tuple())])
        visited_contexts: dict[tuple[str, str], tuple[str, ...]] = {
            (executable_path, architecture): tuple()
        }
        while queue:
            image_path, slice_info, depth, ancestry, inherited_rpaths = queue.popleft()
            node_key = (image_path, architecture)
            if node_key not in node_keys:
                node_keys.add(node_key)
                nodes.append({
                    "path": image_path,
                    "architecture": architecture,
                    "file_type": slice_info.get("file_type"),
                    "dylib_id": slice_info.get("dylib_id"),
                    "dependency_count": len(slice_info.get("dependencies", [])),
                })
            loader_dir = posixpath.dirname(image_path)
            search_rpaths = _expanded_rpaths(
                slice_info, image_path, executable_dir, inherited_rpaths, app_root
            )
            for dependency in slice_info.get("dependencies", []):
                if total >= MAX_GRAPH_EDGES:
                    truncated = True
                    break
                total += 1
                install_name = dependency.get("install_name", "")
                kind = dependency.get("kind", "load")
                status, resolved_path, candidates = _resolve_install_name(
                    install_name, loader_dir, executable_dir, search_rpaths,
                    app_root, members, duplicates,
                )
                counts[status] += 1
                target_item = inventory.get(resolved_path) if resolved_path else None
                target_slices = ((target_item or {}).get("binary") or {}).get("architectures", [])
                target_slice = next((item for item in target_slices
                                     if item.get("architecture") == architecture), None)
                inspected = bool(target_slices)
                architecture_present = (target_slice is not None) if inspected else None
                traversed = False
                cycle = False
                note = ""

                if status == "system":
                    note = "System-library path recognized by name; the host library was not inspected."
                elif status == "ambiguous":
                    note = "The IPA contains duplicate archive entries at this path."
                elif status == "bundled":
                    if not inspected:
                        note = "The archive member exists, but no Mach-O headers were inspected for it."
                    elif target_slice is None:
                        note = f"The inspected binary has no {architecture} slice."
                    elif target_slice.get("file_type") != "dylib":
                        note = "The resolved image is not an MH_DYLIB and was not traversed."
                    else:
                        target_key = (resolved_path, architecture)
                        if target_key in {(path, architecture) for path in ancestry}:
                            cycle = True
                            note = "Dependency cycle points back to an image on the current path."
                        elif target_key in visited_contexts:
                            prior_context = visited_contexts[target_key]
                            if prior_context != search_rpaths:
                                rpath_context_conflict = True
                            note = "Image was already reached through another dependency edge."
                        elif len(visited_contexts) >= MAX_GRAPH_IMAGES:
                            truncated = True
                            note = f"The {MAX_GRAPH_IMAGES}-image traversal limit was reached."
                        else:
                            visited_contexts[target_key] = search_rpaths
                            queue.append((
                                resolved_path,
                                target_slice,
                                depth + 1,
                                ancestry + (resolved_path,),
                                search_rpaths,
                            ))
                            traversed = True

                if len(entries) < MAX_GRAPH_EDGES:
                    entries.append({
                        "from_path": image_path,
                        "depth": depth,
                        "architecture": architecture,
                        "install_name": install_name,
                        "kind": kind,
                        "status": status,
                        "resolved_path": resolved_path,
                        "resolved_binary_inspected": inspected,
                        "resolved_architecture_present": architecture_present,
                        "traversed": traversed,
                        "cycle": cycle,
                        "candidate_count": len(candidates),
                        "note": note,
                    })
            if truncated:
                break
        if truncated:
            break

    return {
        "scope": (
            "Recursively follows inspected bundled MH_DYLIB images for each main-executable architecture. "
            "Static path reconstruction only; this is not dyld and does not resolve symbols or system libraries."
        ),
        "counts": counts,
        "total": total,
        "truncated": truncated,
        "nodes": nodes,
        "entries": entries,
        "rpath_context_conflict": rpath_context_conflict,
    }
