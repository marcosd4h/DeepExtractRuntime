"""Core utilities for querying function_index.json files.

Provides module discovery, function index loading, library-tag filtering,
file grouping, and statistics for DeepExtractIDA extraction outputs.
"""

from __future__ import annotations

import json
import re
import threading
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Optional

from ..config import get_config_value
from ..db_paths import (
    DB_NAME_RE as _DB_NAME_RE,
    _auto_workspace_root,
    workspace_root_from_analysis_db,
)
from ..errors import log_warning


WORKSPACE_ROOT = _auto_workspace_root()

EXTRACTED_CODE_DIR = WORKSPACE_ROOT / "extracted_code"
FUNCTION_INDEX_FILENAME = "function_index.json"

# Library tags as defined in the function_index format reference
LIBRARY_TAGS = frozenset({"WIL", "STL", "WRL", "CRT", "ETW/TraceLogging", "FLIRT_LIB"})

_cached_module_list: list[str] | None = None
_cached_module_list_mtime: float = 0.0
_cached_module_list_fingerprint: tuple[tuple[str, int | None], ...] | None = None
_module_list_by_dir: dict[str, tuple[list[str], tuple[tuple[str, int | None], ...]]] = {}
_cached_function_indexes: dict[str, tuple[int, dict[str, dict[str, Any]]]] = {}
_cached_function_indexes_lock = threading.Lock()


def _code_dir(workspace_root: Path | str | None = None) -> Path:
    """Return ``extracted_code`` for *workspace_root*, or the overlay default."""
    if workspace_root is None:
        return EXTRACTED_CODE_DIR
    return Path(workspace_root) / "extracted_code"


def _scan_module_discovery_state(
    code_dir: Path | None = None,
) -> tuple[list[str], tuple[tuple[str, int | None], ...]]:
    """Return discovered modules and a fingerprint for cache invalidation."""
    from helpers.module_discovery import iter_module_dirs

    discovered = iter_module_dirs(
        code_dir if code_dir is not None else EXTRACTED_CODE_DIR,
        require_function_index=True,
    )

    modules = [mod.name for mod in discovered]
    fingerprint_entries: list[tuple[str, int | None]] = []
    for mod in discovered:
        index_path = mod.path / FUNCTION_INDEX_FILENAME
        try:
            index_mtime_ns: int | None = index_path.stat().st_mtime_ns
        except OSError:
            index_mtime_ns = -1
        fingerprint_entries.append((mod.name, index_mtime_ns))

    fingerprint_entries.sort()
    return modules, tuple(fingerprint_entries)


# ---------------------------------------------------------------------------
# Module discovery
# ---------------------------------------------------------------------------


def list_extracted_modules(workspace_root: Path | str | None = None) -> list[str]:
    """Return sorted list of module folder names under extracted_code/.

    Only includes directories that contain a function_index.json file.
    Results are cached and invalidated when the discovered module set changes.
    When *workspace_root* is set, scan that tree — not the overlay
    ``EXTRACTED_CODE_DIR``.
    """
    global _cached_module_list, _cached_module_list_fingerprint
    global _cached_module_list_mtime

    code_dir = _code_dir(workspace_root)
    if not code_dir.is_dir():
        return []

    result, fingerprint = _scan_module_discovery_state(code_dir)
    if workspace_root is None:
        if (
            _cached_module_list is not None
            and fingerprint == _cached_module_list_fingerprint
        ):
            return _cached_module_list

        _cached_module_list = result
        _cached_module_list_fingerprint = fingerprint
        try:
            _cached_module_list_mtime = code_dir.stat().st_mtime
        except OSError:
            _cached_module_list_mtime = 0.0
        return result

    try:
        key = str(code_dir.resolve())
    except OSError:
        key = str(code_dir)
    cached = _module_list_by_dir.get(key)
    if cached is not None and cached[1] == fingerprint:
        return cached[0]
    _module_list_by_dir[key] = (result, fingerprint)
    return result


def resolve_module_dir(
    module_name: str,
    workspace_root: Path | str | None = None,
) -> Optional[Path]:
    """Resolve a module name to its extracted_code directory.

    Accepts exact folder names (e.g., 'appinfo_dll') or original filenames
    (e.g., 'appinfo.dll'). Returns None if not found.
    """
    code_dir = _code_dir(workspace_root)
    # Try exact match first
    candidate = code_dir / module_name
    if candidate.is_dir() and (candidate / FUNCTION_INDEX_FILENAME).is_file():
        return candidate

    # Try sanitized name: stem_extension (e.g., appinfo.dll -> appinfo_dll)
    if "." in module_name:
        stem, ext = module_name.rsplit(".", 1)
        sanitized = f"{stem}_{ext}"
        candidate = code_dir / sanitized
        if candidate.is_dir() and (candidate / FUNCTION_INDEX_FILENAME).is_file():
            return candidate

    # Try case-insensitive match
    if code_dir.is_dir():
        lower = module_name.lower()
        for d in code_dir.iterdir():
            if d.is_dir() and d.name.lower() == lower:
                if (d / FUNCTION_INDEX_FILENAME).is_file():
                    return d

    # Fallback: treat underscores and dots as interchangeable.
    # DB filenames flatten all dots to underscores (e.g. windows.storage.dll
    # becomes windows_storage_dll_<hash>.db), but extracted_code folders
    # preserve dots in the PE stem (windows.storage_dll).  Normalize both
    # sides so they can match despite the ambiguity.
    if code_dir.is_dir():
        normalized_input = module_name.lower().replace(".", "_")
        for d in code_dir.iterdir():
            if d.is_dir() and d.name.lower().replace(".", "_") == normalized_input:
                if (d / FUNCTION_INDEX_FILENAME).is_file():
                    return d

    return None


def function_index_path(
    module_name: str,
    *,
    workspace_root: Path | str | None = None,
) -> Optional[Path]:
    """Return the absolute path to a module's function_index.json, or None."""
    mod_dir = resolve_module_dir(module_name, workspace_root)
    if mod_dir is None:
        return None
    idx = mod_dir / FUNCTION_INDEX_FILENAME
    return idx if idx.is_file() else None


# ---------------------------------------------------------------------------
# Function index loading
# ---------------------------------------------------------------------------


def load_function_index(
    module_name: str,
    *,
    workspace_root: Path | str | None = None,
    warn_on_missing: bool = True,
) -> Optional[dict[str, dict[str, Any]]]:
    """Load function_index.json for a module.

    Returns the parsed dict mapping function names to:
    {files, library, function_id, has_decompiled, has_assembly}
    (legacy format uses ``file`` instead of ``files``),
    or None if the module or index file is not found.

    Set *warn_on_missing* to ``False`` to suppress the warning when the
    index file does not exist (useful for speculative lookups that have
    a fallback path).
    """
    idx_path = function_index_path(module_name, workspace_root=workspace_root)
    if idx_path is None:
        if warn_on_missing:
            log_warning(
                f"Function index not found for module '{module_name}'",
                "NOT_FOUND",
            )
        return None
    return _load_function_index_file(idx_path)


_CONSOLIDATED_CACHE_DIR = WORKSPACE_ROOT / ".claude" / "cache"
_CONSOLIDATED_CACHE_FILE = _CONSOLIDATED_CACHE_DIR / "_global_function_index.json"
_consolidated_index_lock = threading.Lock()


def _fingerprint_hash() -> str:
    """Build a hex hash from all modules' function_index.json mtimes."""
    import hashlib
    _, fingerprint = _scan_module_discovery_state()
    h = hashlib.sha1(repr(fingerprint).encode(), usedforsecurity=False)
    return h.hexdigest()[:16]


def _load_consolidated_cache() -> dict[str, dict[str, dict[str, Any]]] | None:
    """Try to load the consolidated index from disk if the fingerprint matches."""
    try:
        if not _CONSOLIDATED_CACHE_FILE.is_file():
            return None
        raw = json.loads(_CONSOLIDATED_CACHE_FILE.read_text(encoding="utf-8"))
        if raw.get("fingerprint") != _fingerprint_hash():
            return None
        return raw.get("indexes", {})
    except (OSError, json.JSONDecodeError, KeyError):
        return None


def _save_consolidated_cache(
    indexes: dict[str, dict[str, dict[str, Any]]],
) -> None:
    """Persist the consolidated index to disk."""
    try:
        _CONSOLIDATED_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        payload = {"fingerprint": _fingerprint_hash(), "indexes": indexes}
        _CONSOLIDATED_CACHE_FILE.write_text(
            json.dumps(payload, separators=(",", ":")),
            encoding="utf-8",
        )
    except OSError:
        pass


def load_all_function_indexes(
    *,
    workspace_root: Path | str | None = None,
    max_modules: int | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Load function_index.json for extracted modules.

    Parameters
    ----------
    workspace_root:
        Extraction root containing ``extracted_code/``. When set, do not
        read or write the overlay consolidated cache.
    max_modules:
        Maximum number of modules to load.  Defaults to
        ``scale.max_modules_cross_scan`` from config.  Pass 0 or a
        negative value to load all (use with caution at scale).

    Returns dict: module_name ->
    {function_name -> {files, library, function_id, has_decompiled, has_assembly}}
    (legacy format uses ``file`` instead of ``files``).

    Uses a disk-cached consolidated index (keyed on a fingerprint of all
    module mtimes) to avoid re-reading 195+ individual JSON files on every
    invocation.
    """
    if max_modules is None:
        max_modules = get_config_value("scale.max_modules_cross_scan", 0)

    use_all = not (max_modules and max_modules > 0)
    use_overlay_cache = workspace_root is None

    if use_all and use_overlay_cache:
        with _consolidated_index_lock:
            cached = _load_consolidated_cache()
            if cached is not None:
                return cached

    modules = list_extracted_modules(workspace_root)
    if not use_all and len(modules) > max_modules:
        log_warning(
            f"load_all_function_indexes: {len(modules)} modules available, "
            f"loading first {max_modules}. Pass max_modules=0 to override.",
            "NO_DATA",
        )
        modules = modules[:max_modules]

    from helpers.progress import status_message

    total = len(modules)
    result: dict[str, dict[str, dict[str, Any]]] = {}
    for i, module_name in enumerate(modules, 1):
        if total >= 500 and i % 500 == 0:
            status_message(f"load_all_function_indexes: {i}/{total} modules...")
        index = load_function_index(module_name, workspace_root=workspace_root)
        if index:
            result[module_name] = index

    if use_all and use_overlay_cache:
        with _consolidated_index_lock:
            _save_consolidated_cache(result)

    return result


# ---------------------------------------------------------------------------
# Library tag helpers
# ---------------------------------------------------------------------------


def is_flirt_lib(entry: dict[str, Any]) -> bool:
    """Return True if *entry* is flagged as an IDA FLIRT/FUNC_LIB library function."""
    return bool(entry.get("is_flirt_lib", False)) or entry.get("library") == "FLIRT_LIB"


def get_library_tag(entry: dict[str, Any]) -> Optional[str]:
    """Return the library tag (including ``'FLIRT_LIB'``) or None for application code."""
    tag = entry.get("library")
    return tag if tag is not None else ("FLIRT_LIB" if is_flirt_lib(entry) else None)


def is_library_function(entry: dict[str, Any]) -> bool:
    """Check if a function_index entry represents library/boilerplate code."""
    return get_library_tag(entry) is not None


def is_application_function(entry: dict[str, Any]) -> bool:
    """Check if a function_index entry represents application (non-library) code."""
    return get_library_tag(entry) is None


def get_files(entry: dict[str, Any]) -> list[str]:
    """Return list of .cpp files for a function index entry.

    Handles both the new ``"files"`` array format and the legacy
    ``"file"`` string format transparently.
    """
    files = entry.get("files")
    if isinstance(files, list):
        return files
    f = entry.get("file")
    return [f] if isinstance(f, str) else []


def get_primary_file(entry: dict[str, Any]) -> str | None:
    """Return the primary .cpp file for a function, or None."""
    files = get_files(entry)
    return files[0] if files else None


def get_asm_files(entry: dict[str, Any]) -> list[str]:
    """Return list of .asm files for a function index entry."""
    asm_files = entry.get("asm_files")
    if isinstance(asm_files, list):
        return [f for f in asm_files if isinstance(f, str)]
    f = entry.get("asm_file")
    return [f] if isinstance(f, str) else []


def get_primary_asm_file(entry: dict[str, Any]) -> str | None:
    """Return the primary .asm file for a function, or None."""
    asm_files = get_asm_files(entry)
    return asm_files[0] if asm_files else None


def get_address(entry: dict[str, Any]) -> str | None:
    """Return the hex address string from a function_index entry, or None."""
    addr = entry.get("address")
    if isinstance(addr, str) and addr:
        return addr
    if isinstance(addr, int) and not isinstance(addr, bool):
        from ..individual_analysis_db.records import to_unsigned_ea

        u64 = to_unsigned_ea(addr)
        return f"0x{u64:X}" if u64 is not None else None
    return None


def has_decompiled(entry: dict[str, Any]) -> bool:
    """Check if a function_index entry has valid decompiled output."""
    return bool(entry.get("has_decompiled", len(get_files(entry)) > 0))


def has_assembly(entry: dict[str, Any]) -> bool:
    """Check if a function_index entry has assembly code available."""
    return bool(entry.get("has_assembly", False))


def get_function_id(entry: dict[str, Any]) -> int | None:
    """Return function_id from a function_index entry, or None."""
    value = entry.get("function_id")
    return value if isinstance(value, int) else None


def filter_decompiled(
    index: dict[str, dict[str, Any]],
    decompiled: bool = True,
) -> dict[str, dict[str, Any]]:
    """Filter function index entries by decompilation availability."""
    return {k: v for k, v in index.items() if has_decompiled(v) is decompiled}


def build_id_map(
    index: dict[str, dict[str, Any]],
) -> dict[int, tuple[str, dict[str, Any]]]:
    """Build reverse map: function_id -> (function_name, entry)."""
    return {
        function_id: (func_name, entry)
        for func_name, entry in index.items()
        for function_id in [get_function_id(entry)]
        if function_id is not None
    }


def search_index(
    index: dict[str, dict[str, Any]],
    pattern: str,
    case_sensitive: bool = False,
    mode: str = "substring",
    fuzzy_threshold: float = 0.6,
) -> dict[str, dict[str, Any]]:
    """Search function names in an already-loaded function index.

    Args:
        index: The function_index dict (name -> entry).
        pattern: Search term -- literal substring, regex, or fuzzy target.
        case_sensitive: Whether matching is case-sensitive (substring/fuzzy).
        mode: ``"substring"`` (default), ``"regex"``, or ``"fuzzy"``.
        fuzzy_threshold: Minimum ``SequenceMatcher.ratio()`` for fuzzy mode.

    Returns:
        Dict of matching ``{function_name: entry}`` pairs.
    """
    if mode == "regex":
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            compiled = re.compile(pattern, flags)
        except re.error as exc:
            log_warning(
                f"Invalid regex pattern '{pattern}': {exc}",
                "PARSE_ERROR",
            )
            return {}
        return {k: v for k, v in index.items() if compiled.search(k)}

    if mode == "fuzzy":
        pat = pattern if case_sensitive else pattern.lower()
        results: dict[str, dict[str, Any]] = {}
        for k, v in index.items():
            k_cmp = k if case_sensitive else k.lower()
            if pat in k_cmp:
                results[k] = v
            elif SequenceMatcher(None, pat, k_cmp).ratio() >= fuzzy_threshold:
                results[k] = v
        return results

    # Default: substring
    if case_sensitive:
        return {k: v for k, v in index.items() if pattern in k}
    pat = pattern.lower()
    return {k: v for k, v in index.items() if pat in k.lower()}


def filter_by_library(
    index: dict[str, dict[str, Any]],
    library: Optional[str] = None,
    app_only: bool = False,
    lib_only: bool = False,
) -> dict[str, dict[str, Any]]:
    """Filter function index entries by library tag.

    Args:
        index: The function_index dict.
        library: Filter to specific library tag (e.g., 'WIL', 'STL').
        app_only: If True, return only application code (library=null).
        lib_only: If True, return only library/boilerplate code.

    Returns:
        Filtered dict with matching entries.
    """
    if library:
        return {k: v for k, v in index.items() if get_library_tag(v) == library}
    if app_only:
        return {k: v for k, v in index.items() if is_application_function(v)}
    if lib_only:
        return {k: v for k, v in index.items() if is_library_function(v)}
    return index


# ---------------------------------------------------------------------------
# Grouping and statistics
# ---------------------------------------------------------------------------


def group_by_file(index: dict[str, dict[str, Any]]) -> dict[Optional[str], list[str]]:
    """Group function names by the .cpp file they belong to.

    Functions that appear in multiple files are listed under each file.
    Functions with no files are grouped under ``None``.

    Returns dict: filename-or-None -> [function_name, ...].
    """
    groups: dict[Optional[str], list[str]] = {}
    for func_name, entry in index.items():
        files = get_files(entry)
        if files:
            for fname in files:
                groups.setdefault(fname, []).append(func_name)
        else:
            groups.setdefault(None, []).append(func_name)
    return groups


def group_by_library(index: dict[str, dict[str, Any]]) -> dict[Optional[str], list[str]]:
    """Group function names by their library tag.

    Returns dict: library_tag (or None for app code) -> [function_name, ...].
    """
    groups: dict[Optional[str], list[str]] = {}
    for func_name, entry in index.items():
        tag = get_library_tag(entry)
        groups.setdefault(tag, []).append(func_name)
    return groups


def compute_stats(index: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Compute summary statistics for a function index.

    Returns dict with total_functions, app_functions, library_functions,
    library_breakdown, flirt_lib_count, file_count, files, decompiled_count,
    assembly_count, and no_decompiled_count.
    """
    lib_groups = group_by_library(index)
    file_groups = group_by_file(index)

    app_count = len(lib_groups.get(None, []))
    lib_count = sum(len(v) for k, v in lib_groups.items() if k is not None)

    breakdown = {}
    for tag, funcs in lib_groups.items():
        if tag is not None:
            breakdown[tag] = len(funcs)

    flirt_lib_count = sum(1 for entry in index.values() if is_flirt_lib(entry))
    decompiled_count = sum(1 for entry in index.values() if has_decompiled(entry))
    assembly_count = sum(1 for entry in index.values() if has_assembly(entry))
    no_decompiled_count = len(index) - decompiled_count
    files = sorted(fname for fname in file_groups.keys() if isinstance(fname, str))

    return {
        "total_functions": len(index),
        "app_functions": app_count,
        "library_functions": lib_count,
        "library_breakdown": breakdown,
        "flirt_lib_count": flirt_lib_count,
        "file_count": len(files),
        "files": files,
        "decompiled_count": decompiled_count,
        "assembly_count": assembly_count,
        "no_decompiled_count": no_decompiled_count,
    }


# ---------------------------------------------------------------------------
# Cross-module lookup
# ---------------------------------------------------------------------------


def apply_db_function_ids(
    entries: list[dict[str, Any]],
    *,
    name_key: str = "function_name",
    module_key: str = "module",
    id_key: str = "function_id",
    workspace_root: Path | str | None = None,
) -> None:
    """Overwrite *entries* ``function_id`` values with DB-authoritative IDs.

    Opens each distinct module DB at most once. Entries whose name cannot be
    uniquely resolved in the DB get ``function_id = None`` (never a stale
    index ID). Does not read ``db_path`` from entries.
    """
    from ..db_paths import resolve_module_db, resolve_module_db_auto
    from ..function_resolver import lookup_db_function_id
    from ..individual_analysis_db import open_individual_analysis_db

    by_module: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        mod = entry.get(module_key)
        if not mod:
            entry[id_key] = None
            continue
        by_module.setdefault(mod, []).append(entry)

    root = Path(workspace_root) if workspace_root is not None else None
    for mod, mod_entries in by_module.items():
        if root is not None:
            db_path = resolve_module_db(mod, root, require_complete=False)
        else:
            db_path = resolve_module_db_auto(mod, require_complete=False)
        if not db_path:
            for entry in mod_entries:
                entry[id_key] = None
            continue
        try:
            with open_individual_analysis_db(db_path) as db:
                for entry in mod_entries:
                    name = entry.get(name_key) or ""
                    entry[id_key] = lookup_db_function_id(db, name) if name else None
        except (OSError, RuntimeError, ValueError):
            for entry in mod_entries:
                entry[id_key] = None


def lookup_function(
    function_name: str,
    module_name: Optional[str] = None,
    *,
    max_modules: int | None = None,
    workspace_root: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Find exact function name matches across one or all modules.

    Parameters
    ----------
    max_modules:
        When *module_name* is ``None``, limit the number of modules searched.
        Defaults to ``scale.max_modules_search_all`` from config.
    workspace_root:
        Extraction root. When set, list and load indexes from that tree.

    Returns list of dicts with: function_name, module, files, file, file_path,
    library, function_id, has_decompiled, has_assembly.

    ``file`` is the primary (first) filename for backward compatibility;
    ``files`` is the full list.

    ``function_id`` is resolved from the analysis DB when available. Index
    IDs are never returned when the DB cannot uniquely resolve the name.
    """
    results: list[dict[str, Any]] = []
    if module_name:
        modules = [module_name]
    else:
        modules = list_extracted_modules(workspace_root)
        if max_modules is None:
            max_modules = get_config_value("scale.max_modules_search_all", 0)
        if max_modules and max_modules > 0 and len(modules) > max_modules:
            modules = modules[:max_modules]

    for mod in modules:
        index = load_function_index(mod, workspace_root=workspace_root)
        if index is None:
            continue
        if function_name in index:
            entry = index[function_name]
            mod_dir = resolve_module_dir(mod, workspace_root)
            entry_files = get_files(entry)
            primary = entry_files[0] if entry_files else None
            if primary is None:
                file_path = None
            else:
                file_path = str(mod_dir / primary) if mod_dir else primary
            entry_asm_files = get_asm_files(entry)
            primary_asm = entry_asm_files[0] if entry_asm_files else None
            if primary_asm is None:
                asm_file_path = None
            else:
                asm_file_path = str(mod_dir / primary_asm) if mod_dir else primary_asm
            results.append({
                "function_name": function_name,
                "module": mod,
                "files": entry_files,
                "file": primary,
                "file_path": file_path,
                "asm_files": entry_asm_files,
                "asm_file": primary_asm,
                "asm_file_path": asm_file_path,
                "address": get_address(entry),
                "library": get_library_tag(entry),
                "is_flirt_lib": is_flirt_lib(entry),
                "function_id": None,
                "has_decompiled": has_decompiled(entry),
                "has_assembly": has_assembly(entry),
            })
    apply_db_function_ids(results, workspace_root=workspace_root)
    return results


def resolve_function_file(
    function_name: str,
    module_name: Optional[str] = None,
    *,
    workspace_root: Path | str | None = None,
) -> Optional[Path]:
    """Resolve a function name to its absolute .cpp file path.

    Returns the Path to the .cpp file, or None if not found.
    When module_name is omitted, searches all modules (returns first match).
    """
    matches = lookup_function(
        function_name,
        module_name=module_name,
        workspace_root=workspace_root,
    )
    if not matches:
        return None
    file_path = matches[0].get("file_path")
    if not file_path:
        return None
    return Path(file_path)


def resolve_asm_file(
    function_name: str,
    module_name: Optional[str] = None,
    *,
    workspace_root: Path | str | None = None,
) -> Optional[Path]:
    """Resolve a function name to its absolute .asm file path, or None."""
    matches = lookup_function(
        function_name,
        module_name=module_name,
        workspace_root=workspace_root,
    )
    if not matches:
        return None
    asm_file_path = matches[0].get("asm_file_path")
    if not asm_file_path:
        return None
    return Path(asm_file_path)


def resolve_function_batch(
    function_names: list[str],
    module_name: Optional[str] = None,
    *,
    skip_library: bool = True,
    short_name_fallback: bool = True,
    workspace_root: Path | str | None = None,
) -> dict[str, Any]:
    """Resolve a list of function names to their function_index entries.

    ``function_id`` values are filled from the analysis DB (never a stale
    index ID). ``skip_library`` defaults True for library callers; the
    lookup CLI passes False unless ``--skip-library`` is set.
    """
    resolved: list[dict[str, Any]] = []
    unresolved: list[str] = []
    skipped_library = 0
    ambiguous_names: list[str] = []

    modules = [module_name] if module_name else list_extracted_modules(workspace_root)
    indexes: dict[str, dict[str, dict[str, Any]]] = {}
    mod_dirs: dict[str, Optional[Path]] = {}

    for mod in modules:
        idx = load_function_index(mod, workspace_root=workspace_root)
        if idx is None:
            continue
        indexes[mod] = idx
        mod_dirs[mod] = resolve_module_dir(mod, workspace_root)

    def _build_entry(
        name: str, mod: str, entry: dict[str, Any], via: Optional[str] = None
    ) -> dict[str, Any]:
        entry_files = get_files(entry)
        primary = entry_files[0] if entry_files else None
        mod_dir = mod_dirs.get(mod)
        file_path = str(mod_dir / primary) if (primary and mod_dir) else primary
        entry_asm_files = get_asm_files(entry)
        primary_asm = entry_asm_files[0] if entry_asm_files else None
        asm_file_path = (
            str(mod_dir / primary_asm) if (primary_asm and mod_dir) else primary_asm
        )
        return {
            "function_name": name,
            "function_id": None,
            "module": mod,
            "files": entry_files,
            "file": primary,
            "file_path": file_path,
            "asm_files": entry_asm_files,
            "asm_file": primary_asm,
            "asm_file_path": asm_file_path,
            "address": get_address(entry),
            "library": get_library_tag(entry),
            "is_flirt_lib": is_flirt_lib(entry),
            "resolved_via": via,
        }

    for name in function_names:
        matches: list[tuple[str, dict[str, Any]]] = []
        for mod, idx in indexes.items():
            if name in idx:
                matches.append((mod, idx[name]))
        if matches:
            usable: list[tuple[str, dict[str, Any]]] = []
            for mod, entry in matches:
                if skip_library and is_library_function(entry):
                    skipped_library += 1
                    continue
                usable.append((mod, entry))
            if not usable:
                continue
            mod, entry = usable[0]
            built = _build_entry(name, mod, entry)
            if len(usable) > 1:
                built["candidate_modules"] = [m for m, _ in usable]
                ambiguous_names.append(name)
            resolved.append(built)
            continue

        if short_name_fallback and "::" in name:
            short = name.rsplit("::", 1)[-1]
            candidates: list[tuple[str, str, dict[str, Any]]] = []
            for mod, idx in indexes.items():
                for k, entry in idx.items():
                    if k.endswith("::" + short) or k == short:
                        candidates.append((mod, k, entry))
            if len(candidates) == 1:
                mod, k, entry = candidates[0]
                if skip_library and is_library_function(entry):
                    skipped_library += 1
                    continue
                resolved.append(_build_entry(name, mod, entry, via="short_name"))
                continue

        unresolved.append(name)

    apply_db_function_ids(resolved, workspace_root=workspace_root)

    by_function_id = {
        e["function_id"]: e["function_name"]
        for e in resolved
        if e["function_id"] is not None
    }

    return {
        "status": "ok",
        "total": len(function_names),
        "resolved": len(resolved),
        "unresolved": len(unresolved),
        "skipped_library": skipped_library,
        "functions": resolved,
        "unresolved_names": unresolved,
        "by_function_id": by_function_id,
        "ambiguous_names": ambiguous_names,
    }


# ---------------------------------------------------------------------------
# DB-path bridge (resolve module name from a DB, then load its index)
# ---------------------------------------------------------------------------


def _load_function_index_file(
    idx_path: Path,
) -> Optional[dict[str, dict[str, Any]]]:
    """Load and sanitize a function_index.json from an explicit path."""
    try:
        stat = idx_path.stat()
        mtime_ns = stat.st_mtime_ns
    except OSError as exc:
        log_warning(
            f"Cannot stat function index {idx_path}: {exc}",
            "DB_ERROR",
        )
        return None

    cache_key = str(idx_path.resolve())
    with _cached_function_indexes_lock:
        cached = _cached_function_indexes.get(cache_key)
        if cached is not None and cached[0] == mtime_ns:
            return cached[1]

    try:
        with open(idx_path, "r", encoding="utf-8") as f:
            parsed = json.load(f)
    except json.JSONDecodeError as exc:
        with _cached_function_indexes_lock:
            _cached_function_indexes.pop(cache_key, None)
        log_warning(
            f"Invalid JSON in function index {idx_path}: {exc}",
            "PARSE_ERROR",
        )
        return None
    except OSError as exc:
        with _cached_function_indexes_lock:
            _cached_function_indexes.pop(cache_key, None)
        log_warning(
            f"Cannot read function index {idx_path}: {exc}",
            "DB_ERROR",
        )
        return None

    if not isinstance(parsed, dict):
        with _cached_function_indexes_lock:
            _cached_function_indexes.pop(cache_key, None)
        log_warning(
            f"Invalid function index {idx_path}: expected top-level object, "
            f"got {type(parsed).__name__}",
            "PARSE_ERROR",
        )
        return None

    sanitized: dict[str, dict[str, Any]] = {}
    invalid_entries = 0
    for name, entry in parsed.items():
        if isinstance(name, str) and isinstance(entry, dict):
            sanitized[name] = entry
        else:
            invalid_entries += 1

    if invalid_entries:
        log_warning(
            f"Skipped {invalid_entries} malformed entries in function index {idx_path}",
            "PARSE_ERROR",
        )

    with _cached_function_indexes_lock:
        _cached_function_indexes[cache_key] = (mtime_ns, sanitized)
    return sanitized


def load_function_index_for_db(db_path: str | Path) -> Optional[dict[str, dict[str, Any]]]:
    """Load the function_index for the module whose analysis DB is at *db_path*.

    Resolution order:

    1. If *db_path* lives under ``extracted_dbs/``, look in the sibling
       ``extracted_code/<stem>/function_index.json`` (works for a
       detached extraction that is not the runtime workspace).
    2. Infer the module name from the DB filename and load via the
       auto-detected workspace.
    3. Open the DB and retry with ``file_info.file_name``.

    Returns ``None`` when no matching function_index.json exists.
    """
    from ..module_discovery import find_module_dir

    path = Path(db_path)
    inferred_ws = workspace_root_from_analysis_db(path)
    m = _DB_NAME_RE.match(path.name)
    inferred_name = m.group(1) if m else None

    if inferred_ws is not None and inferred_name:
        code_dir = inferred_ws / "extracted_code"
        module_dir = find_module_dir(code_dir, inferred_name)
        if module_dir is not None:
            idx = module_dir / FUNCTION_INDEX_FILENAME
            if idx.is_file():
                loaded = _load_function_index_file(idx)
                if loaded is not None:
                    return loaded

    if inferred_name:
        result = load_function_index(inferred_name, warn_on_missing=False)
        if result is not None:
            return result

    from ..individual_analysis_db import open_individual_analysis_db

    try:
        with open_individual_analysis_db(path) as db:
            info = db.get_file_info()
            if info and info.file_name:
                if inferred_ws is not None:
                    module_dir = find_module_dir(
                        inferred_ws / "extracted_code", info.file_name
                    )
                    if module_dir is not None:
                        idx = module_dir / FUNCTION_INDEX_FILENAME
                        if idx.is_file():
                            loaded = _load_function_index_file(idx)
                            if loaded is not None:
                                return loaded
                return load_function_index(info.file_name)
    except (json.JSONDecodeError, OSError) as exc:
        log_warning(
            f"Failed to load function index for DB {db_path}: {exc}",
            "DB_ERROR",
        )
    except (RuntimeError, ValueError, KeyError) as exc:
        log_warning(
            f"Unexpected error loading function index for DB {db_path}: {exc}",
            "UNKNOWN",
        )
    return None


def get_library_tag_for_function(
    function_name: str,
    function_index: Optional[dict[str, dict[str, Any]]],
) -> Optional[str]:
    """Return the library tag for *function_name*, or ``None`` (app code).

    Convenience wrapper used by classification and filtering scripts.
    """
    if function_index is None:
        return None
    entry = function_index.get(function_name)
    if entry is None:
        return None
    return get_library_tag(entry)


# ---------------------------------------------------------------------------
# Argparse helper for --app-only
# ---------------------------------------------------------------------------


def add_app_only_argument(parser) -> None:
    """Add the standard ``--app-only`` flag to an argparse parser.

    Scripts that iterate over all functions in a module should call this
    during argument setup and check ``args.app_only`` to filter library
    boilerplate (WIL, STL, WRL, CRT, ETW, FLIRT_LIB) from results.

    Usage::

        add_app_only_argument(parser)
        args = parser.parse_args()
        # ... load function_index ...
        if args.app_only:
            function_index = filter_application_functions(function_index)
    """
    parser.add_argument(
        "--app-only",
        action="store_true",
        default=False,
        dest="app_only",
        help="Exclude library boilerplate (WIL, STL, WRL, CRT, ETW, FLIRT_LIB) from results",
    )


def filter_application_functions(
    function_index: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Return a copy of *function_index* with library entries removed.

    Keeps only entries where ``is_application_function(entry)`` is True.
    """
    return {
        name: entry
        for name, entry in function_index.items()
        if is_application_function(entry)
    }
