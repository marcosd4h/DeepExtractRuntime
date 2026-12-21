"""Unified function lookup and search.

DB-authoritative resolution: analysis DB rows are the source of truth for
function identity (``function_id`` + name + body). ``function_index.json``
IDs are treated as non-authoritative metadata hints only -- they can drift
across re-extractions and must never select a DB row by ID for a name query.

Usage from any ``_common.py`` that already has ``sys.path`` configured::

    from helpers.function_resolver import resolve_function, search_functions_by_pattern

The resolver works with an **open** ``IndividualAnalysisDB`` instance so
callers retain full control over database lifecycle.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from .db_paths import workspace_root_from_analysis_db
from .function_index import search_index
from .symbol_aliases import resolve_alias_to_vas

if TYPE_CHECKING:
    from .individual_analysis_db import FunctionRecord, IndividualAnalysisDB


def _extract_db_alias_context(
    db: IndividualAnalysisDB,
    workspace_root: Optional[Path] = None,
) -> tuple[Optional[Path], str, Optional[str], Optional[int]]:
    """Derive ``(workspace_root, module_name, sha256, ida_image_base)`` safely from *db*.

    Never falls back to ``_auto_workspace_root()`` when *db* is outside an
    ``extracted_dbs`` directory, preserving full isolation in temporary test
    workspaces. Gracefully tolerates mock DB objects lacking ``db_path`` or
    ``get_file_info``.
    """
    ws_root = workspace_root
    db_path = getattr(db, "db_path", None)
    if ws_root is None and db_path:
        ws_root = workspace_root_from_analysis_db(db_path)
    if ws_root is None:
        return None, "", None, None

    module_name = ""
    sha256: Optional[str] = None
    db_image_base: Optional[int] = None

    get_fi = getattr(db, "get_file_info", None)
    if callable(get_fi):
        try:
            fi = get_fi()
        except Exception:
            fi = None
        if fi is not None:
            module_name = str(getattr(fi, "file_name", "") or "").strip()
            raw_sha = getattr(fi, "sha256_hash", None)
            if isinstance(raw_sha, str) and raw_sha.strip():
                sha256 = raw_sha.strip().lower()
            raw_base = getattr(fi, "ida_image_base", None)
            if raw_base is None:
                raw_base = getattr(fi, "pe_image_base", None)
            if isinstance(raw_base, int) and not isinstance(raw_base, bool):
                db_image_base = (raw_base & 0xFFFFFFFFFFFFFFFF) if raw_base < 0 else raw_base
            elif isinstance(raw_base, str) and raw_base.strip():
                try:
                    parsed_base = int(raw_base.strip(), 16) if raw_base.strip().lower().startswith("0x") else int(raw_base.strip(), 10)
                    db_image_base = (parsed_base & 0xFFFFFFFFFFFFFFFF) if parsed_base < 0 else parsed_base
                except ValueError:
                    db_image_base = None

    if not module_name and db_path:
        stem = Path(db_path).stem
        # Strip trailing hash suffix if present (e.g., hvix64_exe_538732d1de -> hvix64_exe)
        parts = stem.rsplit("_", 1)
        module_name = parts[0] if len(parts) == 2 and len(parts[1]) in (10, 16) else stem

    return ws_root, module_name, sha256, db_image_base


def _resolve_via_external_aliases(
    db: IndividualAnalysisDB,
    name: str,
    *,
    workspace_root: Optional[Path] = None,
) -> list:
    """Resolve *name* via workspace external symbol aliases to DB-authoritative records."""
    get_by_addr = getattr(db, "get_function_by_address", None)
    if not callable(get_by_addr):
        return []
    ws_root, module_name, sha256, db_image_base = _extract_db_alias_context(
        db, workspace_root=workspace_root
    )
    if ws_root is None or not module_name:
        return []

    vas = resolve_alias_to_vas(
        name,
        module_name,
        ws_root,
        module_sha256=sha256,
        db_image_base=db_image_base,
    )
    if not vas:
        return []

    matched: list = []
    seen_ids: set[int] = set()
    for va in vas:
        try:
            rec = get_by_addr(va)
        except Exception:
            rec = None
        if rec is not None and rec.function_id not in seen_ids:
            seen_ids.add(rec.function_id)
            matched.append(rec)
    return matched


def lookup_db_function_id(
    db: IndividualAnalysisDB,
    name: str,
    *,
    workspace_root: Optional[Path] = None,
) -> Optional[int]:
    """Return the DB-authoritative ``function_id`` for *name*, or ``None``.

    Resolution order: case-insensitive ``function_name``, then
    ``mangled_name``, then exact workspace external symbol alias (via
    ``db.get_function_by_address()``). When multiple rows match, keep only
    casefold-exact hits on either column. Returns ``None`` when zero or still
    more than one row remains (never invents or returns a stale index ID).
    """
    if not name:
        return None
    results = db.get_function_by_name(name)
    if not results:
        results = db.get_function_by_mangled_name(name)
    if not results:
        alias_hits = _resolve_via_external_aliases(db, name, workspace_root=workspace_root)
        if len(alias_hits) == 1:
            return alias_hits[0].function_id
        return None
    if len(results) == 1:
        return results[0].function_id
    if len(results) > 1:
        wanted = name.casefold()
        exact = [
            r for r in results
            if (r.function_name or "").casefold() == wanted
            or (r.mangled_name or "").casefold() == wanted
        ]
        if len(exact) == 1:
            return exact[0].function_id
    return None


def _format_multi_match_error(
    name: str,
    results: list,
    max_display: int,
) -> str:
    lines = [f"Multiple matches for '{name}':"]
    for r in results[:max_display]:
        sig = r.function_signature or ""
        if len(sig) > 60:
            sig = sig[:57] + "..."
        lines.append(f"  ID {r.function_id:>6}: {r.function_name}  {sig}")
    if len(results) > max_display:
        lines.append(f"  ... and {len(results) - max_display} more")
    lines.append("\nUse --id <ID> to select a specific function.")
    return "\n".join(lines)


def resolve_function(
    db: IndividualAnalysisDB,
    *,
    name: Optional[str] = None,
    function_id: Optional[int] = None,
    function_index: Optional[dict[str, Any]] = None,
    allow_partial: bool = True,
    max_display: int = 20,
    workspace_root: Optional[Path] = None,
) -> tuple[Optional[FunctionRecord], Optional[str]]:
    """Unified function lookup: by ID or by name (DB-authoritative).

    Resolution order when *name* is provided:

    1. Exact ``function_name`` match via ``db.get_function_by_name()``
       (case-insensitive ``COLLATE NOCASE`` -- intentional).
    2. Exact ``mangled_name`` match via ``db.get_function_by_mangled_name()``.
    3. Substring match via ``db.search_functions(name_contains=...)``
       when *allow_partial* is True.

    ``function_index`` is accepted for API compatibility but is **not** used
    to select records by index ``function_id``. Index IDs can diverge from
    the analysis DB across re-extractions; the DB is the source of truth.

    When *function_id* is provided it takes priority and skips all name-based
    resolution.

    Args:
        db: An open ``IndividualAnalysisDB`` instance.
        name: Function name to search for.
        function_id: Direct function ID lookup (takes priority over *name*).
        function_index: Ignored for record selection (API compatibility).
        allow_partial: If ``True`` (default), attempt substring matching
            in the DB when exact name/mangled lookups miss.
        max_display: Maximum number of matches to list in error messages
            when multiple functions match.

    Returns:
        ``(func, None)`` on success, or ``(None, error_message)`` on failure.
    """
    del function_index  # retained for API compat; never authoritative for IDs

    # --- By ID (fast path) ---------------------------------------------------
    if function_id is not None:
        func = db.get_function_by_id(function_id)
        if func is None:
            return None, f"No function with ID {function_id} found."
        return func, None

    # --- By name (DB-authoritative) ------------------------------------------
    if not name:
        return None, "Provide a function name or --id."

    results = db.get_function_by_name(name)
    if not results:
        results = db.get_function_by_mangled_name(name)
    if not results:
        results = _resolve_via_external_aliases(db, name, workspace_root=workspace_root)
    if not results and allow_partial:
        results = db.search_functions(name_contains=name)

    if not results:
        return None, (
            f"No function matching '{name}' found. "
            "Use --search to find available functions."
        )

    if len(results) == 1:
        return results[0], None

    return None, _format_multi_match_error(name, results, max_display)


def search_functions_by_pattern(
    db: IndividualAnalysisDB,
    pattern: str,
    *,
    function_index: Optional[dict[str, Any]] = None,
) -> list:
    """Search for functions matching *pattern* (DB-authoritative).

    Resolution order:

    1. DB-backed function-name and signature substring searches.
    2. If *function_index* is provided, use it only to discover candidate
       **names**, then resolve each candidate via DB name/mangled lookup
       (never via index ``function_id``).

    Args:
        db: An open ``IndividualAnalysisDB`` instance.
        pattern: Search term (substring match).
        function_index: Optional name catalog for additional candidates.

    Returns:
        List of ``FunctionRecord`` objects (may be empty).
    """
    results: list[FunctionRecord] = []
    seen_ids: set[int] = set()

    for func in db.search_functions(name_contains=pattern):
        if func.function_id not in seen_ids:
            results.append(func)
            seen_ids.add(func.function_id)

    for func in db.search_functions(signature_contains=pattern):
        if func.function_id not in seen_ids:
            results.append(func)
            seen_ids.add(func.function_id)

    if function_index:
        for fname in search_index(function_index, pattern):
            for func in db.get_function_by_name(fname):
                if func.function_id not in seen_ids:
                    results.append(func)
                    seen_ids.add(func.function_id)
            for func in db.get_function_by_mangled_name(fname):
                if func.function_id not in seen_ids:
                    results.append(func)
                    seen_ids.add(func.function_id)

    return results
