"""Read-only access to individual analysis databases."""

from __future__ import annotations


from pathlib import Path
import json
import re
import sqlite3
import threading
from typing import Any, Iterable, Optional, Set
import warnings

from ..sql_utils import LIKE_ESCAPE, escape_like
from .records import (
    DECOMPILATION_FAILURE_SQL_FILTER,
    DECOMPILATION_FAILURE_SQL_MATCH,
    FileInfoRecord,
    FunctionRecord,
    FunctionWithModuleInfo,
    Page,
    UINT64_MASK,
    UINT64_MOD,
    is_json_sentinel_dict,
    parse_json_safe,
    parse_vtable_context_classes,
    to_sqlite_int64,
    to_unsigned_ea,
)

# Backward-compat aliases for internal use
_escape_like = escape_like
_LIKE_ESCAPE = LIKE_ESCAPE

_SQL_VAR_BATCH = 500


FILE_INFO_TABLE = "file_info"
FUNCTIONS_TABLE = "functions"
FUNCTION_XREFS_TABLE = "function_xrefs"
SCHEMA_VERSION_TABLE = "schema_version"
# v3/v4 relational complement tables (additive to the JSON blob columns in
# file_info). Present on v3/v4-fresh DBs; absent on v1 and empty on
# migrated DBs (created-but-empty).
IMPORTS_TABLE = "imports"
GLOBALS_TABLE = "globals"
SEGMENTS_TABLE = "segments"
MAX_SEGMENT_DECOMPRESS_BYTES: int = 512 * 1024 * 1024
# Set-driven schema-version gate. The producer bumped the analysis DB
# schema from v1 through v4. The gate accepts any version in the set
# and only warns for versions strictly greater than the latest known
# one. LATEST_KNOWN_SCHEMA_VERSION is DERIVED from the set (max) so a
# future bump cannot forget a separate LATEST constant.
ACCEPTED_SCHEMA_VERSIONS: frozenset[int] = frozenset({1, 2, 3, 4})
LATEST_KNOWN_SCHEMA_VERSION: int = max(ACCEPTED_SCHEMA_VERSIONS)

# Full get_imports() row. Table path and JSON fallback MUST emit this
# same key set so callers never see a 2-key subset on v1/v3-migrated.
IMPORT_ROW_KEYS: frozenset[str] = frozenset({
    "name",
    "source_dll",
    "function_name",
    "module_name",
    "raw_module_name",
    "is_api_set",
    "is_delay_loaded",
    "mangled_name",
    "ordinal",
    "iat_ea",
    "function_signature_extended",
    "raw_name",
    "raw_name_mangled",
})

GLOBALS_ROW_KEYS: frozenset[str] = frozenset({
    "name",
    "address",
    "size",
    "section",
    "writable",
    "access_types",
})


def import_function_name(row: dict[str, Any]) -> str:
    """Return the imported/exported function name from a dict row.

    Precedence: ``function_name`` > ``raw_name`` > ``name``.
    """
    for key in ("function_name", "raw_name", "name"):
        value = row.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def import_source_dll(row: dict[str, Any]) -> str:
    """Return the source DLL name from a flat import row.

    Precedence: ``module_name`` > ``source_dll`` > ``raw_module_name``.
    """
    for key in ("module_name", "source_dll", "raw_module_name"):
        value = row.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _parse_ea(value: Any) -> Optional[int]:
    """Parse a table int or JSON hex/decimal ``address`` string into an unsigned 64-bit EA."""
    return to_unsigned_ea(value)


def _normalize_end_ea(
    start_u64: int,
    raw_end_u64: int,
    size_hint: Optional[int] = None,
) -> int:
    """Normalize an exclusive end EA in ``[0, 2^64]``.

    When a segment or function ends at ``0x10000000000000000`` (``2^64``),
    its stored two's-complement end EA wraps to ``0``.
    """
    if raw_end_u64 == 0 and start_u64 > 0:
        if size_hint is None or (
            size_hint > 0 and start_u64 + size_hint == UINT64_MOD
        ):
            return UINT64_MOD
    return raw_end_u64


def _decompress_segment_blob(
    name: str,
    blob: bytes,
    virtual_size: int,
    compression: str,
) -> bytes:
    """Decompress a segment blob with strict size, truncation, and codec checks."""
    import zlib

    if virtual_size < 0 or virtual_size > MAX_SEGMENT_DECOMPRESS_BYTES:
        raise RuntimeError(
            f"Segment {name!r} virtual_size {virtual_size} outside allowed bounds "
            f"[0, {MAX_SEGMENT_DECOMPRESS_BYTES}]"
        )
    norm_comp = (compression or "").strip().lower()
    if norm_comp not in ("zlib", "none", ""):
        raise RuntimeError(
            f"Unsupported compression codec {compression!r} for segment {name!r}"
        )
    if norm_comp in ("none", ""):
        if len(blob) > virtual_size:
            raise RuntimeError(
                f"Uncompressed segment {name!r} size {len(blob)} exceeds "
                f"virtual_size {virtual_size}"
            )
        return blob
    if not blob:
        if virtual_size == 0:
            return b""
        raise RuntimeError(
            f"Compressed segment {name!r} has empty blob for virtual_size {virtual_size}"
        )
    try:
        decomp = zlib.decompressobj()
        out = decomp.decompress(blob, virtual_size + 1)
        if decomp.unconsumed_tail or len(out) > virtual_size:
            raise RuntimeError(
                f"Decompressed segment {name!r} exceeds virtual_size {virtual_size}"
            )
        flushed = decomp.flush()
    except zlib.error as exc:
        raise RuntimeError(
            f"Corrupt zlib stream for segment {name!r}: {exc}"
        ) from exc
    if flushed:
        out += flushed
    if not decomp.eof or decomp.unused_data or len(out) > virtual_size:
        raise RuntimeError(
            f"Invalid or truncated zlib stream for segment {name!r} "
            f"(eof={decomp.eof}, unused={len(decomp.unused_data)}, "
            f"len={len(out)}, virtual_size={virtual_size})"
        )
    return out


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    return bool(value)


def _as_ordinal(value: Any) -> int:
    """Keep producer ``0`` as ``0``. Missing/NULL becomes 0, never None."""
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return 0
        try:
            return int(text, 10)
        except ValueError:
            return 0
    return 0


def _empty_import_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "name": None,
        "source_dll": None,
        "function_name": None,
        "module_name": None,
        "raw_module_name": None,
        "is_api_set": False,
        "is_delay_loaded": False,
        "mangled_name": None,
        "ordinal": 0,
        "iat_ea": None,
        "function_signature_extended": None,
        "raw_name": None,
        "raw_name_mangled": None,
    }
    row.update(overrides)
    return row

RECOMMENDED_FUNCTION_INDEXES: tuple[tuple[str, str], ...] = (
    (
        "idx_functions_name_nocase",
        "CREATE INDEX IF NOT EXISTS idx_functions_name_nocase "
        "ON functions(function_name COLLATE NOCASE)",
    ),
    (
        "idx_functions_signature_nocase",
        "CREATE INDEX IF NOT EXISTS idx_functions_signature_nocase "
        "ON functions(function_signature COLLATE NOCASE)",
    ),
    (
        "idx_functions_mangled_name_nocase",
        "CREATE INDEX IF NOT EXISTS idx_functions_mangled_name_nocase "
        "ON functions(mangled_name COLLATE NOCASE)",
    ),
)


_VALIDATED_PATHS: Set[str] = set()
_VALIDATED_PATHS_LOCK = threading.Lock()

# SQL keywords that mutate data or schema -- blocked for defense-in-depth
# even though the connection is opened read-only (URI ``?mode=ro``) and
# ``PRAGMA query_only = ON`` is set.
_UNSAFE_SQL_PATTERN: re.Pattern[str] = re.compile(
    r"\b(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE|ATTACH|DETACH|REPLACE|REINDEX|VACUUM)\b",
    re.IGNORECASE,
)


def _validate_readonly_sql(sql: str) -> None:
    """Raise :class:`ValueError` if *sql* contains write/DDL keywords.

    This is a defense-in-depth check.  The database connection is
    already opened in read-only mode at the VFS level and with
    ``PRAGMA query_only = ON``, so writes would fail at the SQLite
    layer regardless.  This function catches dangerous statements
    earlier and with a clearer error message.
    """
    stripped = sql.strip()
    if not stripped:
        raise ValueError("Empty SQL statement")
    stripped = re.sub(r"/\*.*?\*/", " ", stripped, flags=re.DOTALL)
    stripped = re.sub(r"--[^\n]*", " ", stripped)
    stripped = re.sub(r"'[^']*'", "''", stripped)
    match = _UNSAFE_SQL_PATTERN.search(stripped)
    if match:
        raise ValueError(
            f"SQL contains disallowed keyword '{match.group()}'. "
            "This database is read-only; only SELECT/PRAGMA queries are permitted "
            "through the public API. Use parameterized queries for all user-supplied values."
        )


def reject_db_mutation(db_path: str | Path) -> dict[str, Any]:
    """Reject runtime attempts to mutate extraction databases."""
    resolved = Path(db_path).expanduser().resolve()
    raise RuntimeError(
        "Extraction analysis databases are read-only and must not be mutated "
        f"by runtime helpers: {resolved}. Run any indexing or maintenance "
        "steps in an explicitly offline workflow outside the DeepExtract runtime."
    )


ensure_performance_indexes = reject_db_mutation


class IndividualAnalysisDB:
    """Read-only access to a per-binary analysis database."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = self._resolve_db_path(db_path)
        self._conn: Optional[sqlite3.Connection] = None
        self._open_lock = threading.Lock()
        self._query_lock = threading.Lock()
        self._file_info_columns: set[str] | None = None
        self._function_columns: set[str] | None = None
        self._segments_lock = threading.Lock()
        self._segments_meta_cache: list[dict[str, Any]] | None = None
        self._segment_data_cache: dict[int, bytes] = {}
        self._cfg_guard_eas_cache: frozenset[int] | None = None

    def __enter__(self) -> "IndividualAnalysisDB":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        if getattr(self, "_conn", None) is not None:
            warnings.warn(
                f"Unclosed IndividualAnalysisDB({self._db_path}). "
                "Use a 'with' block or call .close() explicitly.",
                ResourceWarning,
                stacklevel=2,
            )
            self.close()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def close(self) -> None:
        with self._segments_lock:
            self._segments_meta_cache = None
            self._segment_data_cache.clear()
            self._cfg_guard_eas_cache = None
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def get_file_info(self) -> Optional[FileInfoRecord]:
        query = f"SELECT * FROM {FILE_INFO_TABLE} LIMIT 1"
        return self._fetch_one_file_info(query, ())

    _file_info_columns_lock = threading.Lock()

    def _get_file_info_columns(self) -> set[str]:
        """Return the set of valid column names for the file_info table.

        Introspects via PRAGMA table_info on first call, then caches
        the result for the lifetime of this connection.
        """
        if self._file_info_columns is not None:
            return self._file_info_columns
        with self._file_info_columns_lock:
            if self._file_info_columns is not None:
                return self._file_info_columns
            self._ensure_open()
            assert self._conn is not None
            with self._query_lock:
                cursor = self._conn.execute(f"PRAGMA table_info({FILE_INFO_TABLE})")
                cols = {row[1] for row in cursor.fetchall()}
            self._file_info_columns = cols
            return cols

    _function_columns_lock = threading.Lock()

    def _get_function_columns(self) -> set[str]:
        """Return cached column names for the functions table."""
        if self._function_columns is not None:
            return self._function_columns
        with self._function_columns_lock:
            if self._function_columns is not None:
                return self._function_columns
            self._ensure_open()
            assert self._conn is not None
            with self._query_lock:
                cursor = self._conn.execute(f"PRAGMA table_info({FUNCTIONS_TABLE})")
                cols = {row[1] for row in cursor.fetchall()}
            self._function_columns = cols
            return cols

    def get_file_info_field(self, field_name: str) -> Any:
        allowed = self._get_file_info_columns()
        if field_name not in allowed:
            raise ValueError(f"Invalid file_info column: {field_name}")
        query = f"SELECT {field_name} FROM {FILE_INFO_TABLE} LIMIT 1"
        rows = self._fetch_rows(query, ())
        if not rows:
            return None
        return rows[0][0]

    def _has_table(self, table_name: str) -> bool:
        """Return True if *table_name* exists in this DB."""
        self._ensure_open()
        assert self._conn is not None
        with self._query_lock:
            cursor = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table_name,),
            )
            return cursor.fetchone() is not None

    def _import_row_from_table(self, row: sqlite3.Row) -> Optional[dict[str, Any]]:
        cols = set(row.keys())

        def col(name: str, default: Any = None) -> Any:
            return row[name] if name in cols else default

        function_name = col("function_name")
        module_name = col("module_name")
        raw_module_name = col("raw_module_name")
        mangled_name = col("mangled_name")
        signature = col("function_signature_extended")
        ordinal = _as_ordinal(col("ordinal", 0))
        fn = function_name if isinstance(function_name, str) and function_name else ""
        if not fn and ordinal:
            fn = f"ord_{ordinal}"
        if not fn:
            return None
        mod = module_name if isinstance(module_name, str) and module_name else ""
        if not mod and isinstance(raw_module_name, str):
            mod = raw_module_name
        if not mod:
            return None
        raw_mod = raw_module_name if isinstance(raw_module_name, str) and raw_module_name else None
        mangled = mangled_name if isinstance(mangled_name, str) and mangled_name else None
        return _empty_import_row(
            name=fn,
            source_dll=mod,
            function_name=fn,
            module_name=mod,
            raw_module_name=raw_mod,
            is_api_set=_as_bool(col("is_api_set")),
            is_delay_loaded=_as_bool(col("is_delay_loaded")),
            mangled_name=mangled,
            ordinal=ordinal,
            iat_ea=_parse_ea(col("iat_ea")),
            function_signature_extended=(
                signature if isinstance(signature, str) and signature else None
            ),
            raw_name=fn,
            raw_name_mangled=mangled,
        )

    def _import_rows_from_json(self, imports_data: Any) -> list[dict[str, Any]]:
        if not isinstance(imports_data, list):
            return []
        result: list[dict[str, Any]] = []
        for imp in imports_data:
            if not isinstance(imp, dict) or is_json_sentinel_dict(imp):
                continue
            source_dll = (
                imp.get("module_name")
                or imp.get("resolved_module")
                or imp.get("raw_module_name")
            )
            if not isinstance(source_dll, str) or not source_dll:
                continue
            raw_module = imp.get("raw_module_name")
            raw_module_name = raw_module if isinstance(raw_module, str) and raw_module else None
            # JSON is_api_set is module-level; copy onto every function row.
            module_is_api_set = _as_bool(imp.get("is_api_set"))
            funcs = (
                imp.get("functions")
                or imp.get("function_names")
                or imp.get("names")
            )
            if isinstance(funcs, list):
                for entry in funcs:
                    mapped = self._flatten_json_import_entry(
                        entry, source_dll, raw_module_name, module_is_api_set,
                    )
                    if mapped is not None:
                        result.append(mapped)
            # Rare top-level single-name import: imp["name"].
            top = self._flatten_json_import_entry(
                imp, source_dll, raw_module_name, module_is_api_set,
                require_function_keys=True,
            )
            if top is not None:
                result.append(top)
        return result

    def _flatten_json_import_entry(
        self,
        entry: Any,
        source_dll: str,
        raw_module_name: Optional[str],
        module_is_api_set: bool,
        *,
        require_function_keys: bool = False,
    ) -> Optional[dict[str, Any]]:
        if isinstance(entry, str) and entry and not require_function_keys:
            return _empty_import_row(
                name=entry,
                source_dll=source_dll,
                function_name=entry,
                module_name=source_dll,
                raw_module_name=raw_module_name,
                is_api_set=module_is_api_set,
                raw_name=entry,
            )
        if not isinstance(entry, dict) or is_json_sentinel_dict(entry):
            return None
        if require_function_keys and "functions" in entry:
            return None
        fn = (
            entry.get("function_name")
            or entry.get("raw_name")
            or entry.get("name")
        )
        if not isinstance(fn, str) or not fn:
            return None
        mangled = entry.get("mangled_name") or entry.get("raw_name_mangled")
        mangled_name = mangled if isinstance(mangled, str) and mangled else None
        raw_name = entry.get("raw_name")
        raw_name_mangled = entry.get("raw_name_mangled")
        signature = entry.get("function_signature_extended")
        raw_ea = (
            entry.get("iat_ea")
            if entry.get("iat_ea") is not None
            else entry.get("address")
        )
        return _empty_import_row(
            name=fn,
            source_dll=source_dll,
            function_name=fn,
            module_name=source_dll,
            raw_module_name=raw_module_name,
            is_api_set=module_is_api_set,
            is_delay_loaded=_as_bool(entry.get("is_delay_loaded")),
            mangled_name=mangled_name,
            ordinal=_as_ordinal(entry.get("ordinal")),
            iat_ea=_parse_ea(raw_ea),
            function_signature_extended=(
                signature if isinstance(signature, str) and signature else None
            ),
            raw_name=raw_name if isinstance(raw_name, str) and raw_name else fn,
            raw_name_mangled=(
                raw_name_mangled
                if isinstance(raw_name_mangled, str) and raw_name_mangled
                else mangled_name
            ),
        )

    def get_imports(self) -> list[dict[str, Any]]:
        """Return the PE import table as a flat list of full-key dicts.

        Dual-source reader (DB-authoritative):

        - **v3-fresh**: read the structured ``imports`` table.
        - **v1 / v3-migrated (empty table)**: fall back to the
          ``file_info.imports`` JSON column.

        Both paths emit :data:`IMPORT_ROW_KEYS`. Never raises on a v1 DB.
        Never pass the result into a walker that expects nested
        ``module["functions"]``.
        """
        if self._has_table(IMPORTS_TABLE):
            rows = self._fetch_rows(f"SELECT * FROM {IMPORTS_TABLE}", ())
            result = []
            for row in rows:
                mapped = self._import_row_from_table(row)
                if mapped is not None:
                    result.append(mapped)
            if result:
                return result

        try:
            raw = self.get_file_info_field("imports")
        except ValueError:
            return []
        if not isinstance(raw, str) or not raw:
            return []
        try:
            imports_data = json.loads(raw)
        except json.JSONDecodeError:
            return []
        return self._import_rows_from_json(imports_data)

    def get_globals(self) -> list[dict[str, Any]]:
        """Return the module global-variable registry.

        Output keys are pinned to :data:`GLOBALS_ROW_KEYS`. ``address``
        is the table ``ea`` as an int. Rows with a NULL address, size
        ``<= 0``, or a NULL/empty name are skipped. Hex placeholder
        names such as ``0x1803B8000`` are kept. ``.idata`` IAT thunks
        are not filtered. Returns ``[]`` when the table is absent.
        Never raises on a v1 DB.
        """
        if not self._has_table(GLOBALS_TABLE):
            return []
        rows = self._fetch_rows(
            f"SELECT ea, name, size, section, writable, access_types "
            f"FROM {GLOBALS_TABLE}",
            (),
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            ea = row["ea"]
            size = row["size"]
            name = row["name"]
            if ea is None or isinstance(ea, bool) or not isinstance(ea, int):
                continue
            if size is None or isinstance(size, bool) or not isinstance(size, int) or size <= 0:
                continue
            if not isinstance(name, str) or not name:
                continue
            addr = to_unsigned_ea(ea)
            if addr is None:
                continue
            result.append(
                {
                    "name": name,
                    "address": addr,
                    "size": size,
                    "section": row["section"] if isinstance(row["section"], str) else "",
                    "writable": _as_bool(row["writable"]),
                    "access_types": (
                        row["access_types"]
                        if isinstance(row["access_types"], str)
                        else ""
                    ),
                }
            )
        return result

    def _load_segments_meta(self) -> list[dict[str, Any]]:
        """Load and cache raw segment metadata rows with unsigned 64-bit bounds."""
        if self._segments_meta_cache is not None:
            return self._segments_meta_cache
        if not self._has_table(SEGMENTS_TABLE):
            with self._segments_lock:
                self._segments_meta_cache = []
                return []
        rows = self._fetch_rows(
            f"SELECT seg_index, name, start_ea, end_ea, virtual_size, "
            f"perm, seg_type, compression, data_blob "
            f"FROM {SEGMENTS_TABLE} ORDER BY seg_index",
            (),
        )
        loaded: list[dict[str, Any]] = []
        for row in rows:
            start_u64 = to_unsigned_ea(row["start_ea"])
            raw_end_u64 = to_unsigned_ea(row["end_ea"])
            if start_u64 is None or raw_end_u64 is None:
                continue
            vsize = int(row["virtual_size"])
            end_u64 = _normalize_end_ea(start_u64, raw_end_u64, vsize)
            loaded.append({
                "seg_index": int(row["seg_index"]),
                "name": row["name"] or "",
                "start_ea": start_u64,
                "end_ea": end_u64,
                "virtual_size": vsize,
                "perm": int(row["perm"]),
                "seg_type": int(row["seg_type"]),
                "compression": (
                    row["compression"] if row["compression"] is not None else "zlib"
                ),
                "data_blob": (
                    bytes(row["data_blob"]) if row["data_blob"] is not None else b""
                ),
            })
        with self._segments_lock:
            if self._segments_meta_cache is None:
                self._segments_meta_cache = loaded
            return self._segments_meta_cache

    def _get_decompressed_segment_data(self, seg: dict[str, Any]) -> bytes:
        """Decompress and memoize a segment's raw byte payload."""
        seg_idx = seg["seg_index"]
        with self._segments_lock:
            cached = self._segment_data_cache.get(seg_idx)
        if cached is not None:
            return cached
        data = _decompress_segment_blob(
            seg["name"],
            seg["data_blob"],
            seg["virtual_size"],
            seg["compression"],
        )
        with self._segments_lock:
            self._segment_data_cache[seg_idx] = data
        return data

    def get_segments(self, *, decompress: bool = False) -> list[dict[str, Any]]:
        """Return stored segment entries from the v4 ``segments`` table.

        Returns ``[]`` on pre-v4 databases where the ``segments`` table is
        absent. ``start_ea`` and ``end_ea`` are normalized to unsigned 64-bit
        EAs (with ``2^64``-ending segments represented as ``1 << 64``). When
        *decompress* is ``True``, each entry also includes bounded-decompressed
        ``data`` bytes.
        """
        meta = self._load_segments_meta()
        result: list[dict[str, Any]] = []
        for seg in meta:
            entry = dict(seg)
            if decompress:
                entry["data"] = self._get_decompressed_segment_data(seg)
            result.append(entry)
        return result

    def get_segment_at_ea(
        self,
        ea: int | str,
        *,
        decompress: bool = False,
    ) -> Optional[dict[str, Any]]:
        """Return the segment entry containing *ea* (``start_ea <= ea < end_ea``)."""
        ea_u64 = to_unsigned_ea(ea)
        if ea_u64 is None:
            return None
        for seg in self._load_segments_meta():
            if seg["start_ea"] <= ea_u64 < seg["end_ea"]:
                entry = dict(seg)
                if decompress:
                    entry["data"] = self._get_decompressed_segment_data(seg)
                return entry
        return None

    def read_segment_bytes(self, ea: int | str, size: int) -> Optional[bytes]:
        """Read up to *size* virtual bytes starting at *ea* from stored segments.

        Returns ``None`` when *ea* is unmapped or the ``segments`` table is absent.
        """
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError(f"size must be a non-negative integer, got {size!r}")
        ea_u64 = to_unsigned_ea(ea)
        if ea_u64 is None:
            return None
        first_seg = self.get_segment_at_ea(ea_u64, decompress=False)
        if first_seg is None:
            return None
        if size == 0:
            return b""

        chunks: list[bytes] = []
        cur_ea = ea_u64
        rem = size
        seg: Optional[dict[str, Any]] = first_seg
        while seg is not None and rem > 0:
            seg_start = seg["start_ea"]
            seg_end = seg["end_ea"]
            span = seg_end - seg_start
            raw = self._get_decompressed_segment_data(seg)
            offset = cur_ea - seg_start
            avail = span - offset
            if avail <= 0:
                break
            take = min(rem, avail)
            end_off = offset + take
            if end_off <= len(raw):
                chunk = raw[offset:end_off]
            elif offset >= len(raw):
                chunk = b"\x00" * take
            else:
                chunk = raw[offset:] + (b"\x00" * (end_off - len(raw)))
            chunks.append(chunk)
            rem -= take
            cur_ea += take
            if rem <= 0:
                break
            next_seg = self.get_segment_at_ea(cur_ea, decompress=False)
            if next_seg is None or next_seg["start_ea"] != cur_ea:
                break
            seg = next_seg

        return b"".join(chunks)

    _LOAD_CONFIG_GUARD_KEYS: tuple[str, ...] = (
        "guard_cf_check_function",
        "guard_cf_dispatch",
        "guard_xfg_check_function",
        "guard_xfg_dispatch",
        "guard_xfg_table_dispatch",
    )

    def get_cfg_guard_target_eas(self) -> frozenset[int]:
        """Resolve PE LoadConfig CFG/XFG indirect-call guard target code EAs.

        Dereferences the five guard function-pointer slots from
        ``file_info.load_config`` via stored ``segments`` bytes (Schema v4),
        falling back to matching ``inbound_xrefs`` ``source_ea`` against those
        LoadConfig pointer-slot EAs on pre-v4 DBs where ``segments`` is absent.
        Works identically on symbolicated and stripped (``sub_*``) binaries.
        """
        with self._segments_lock:
            if self._cfg_guard_eas_cache is not None:
                return self._cfg_guard_eas_cache

        from .records import parse_json_safe

        if not self._has_table(FILE_INFO_TABLE):
            with self._segments_lock:
                self._cfg_guard_eas_cache = frozenset()
            return frozenset()

        fi_cols = self._get_file_info_columns()
        raw_lc = self.get_file_info_field("load_config") if "load_config" in fi_cols else None
        lc = parse_json_safe(raw_lc)
        if not isinstance(lc, dict):
            with self._segments_lock:
                self._cfg_guard_eas_cache = frozenset()
            return frozenset()

        pe_base = to_unsigned_ea(self.get_file_info_field("pe_image_base")) if "pe_image_base" in fi_cols else None
        ida_base = to_unsigned_ea(self.get_file_info_field("ida_image_base")) if "ida_image_base" in fi_cols else None
        rebase_delta = (
            ((ida_base - pe_base) & UINT64_MASK)
            if (pe_base is not None and ida_base is not None and ida_base != pe_base)
            else 0
        )

        slot_eas: set[int] = set()
        for key in self._LOAD_CONFIG_GUARD_KEYS:
            ea = to_unsigned_ea(lc.get(key))
            if ea is not None and ea != 0:
                slot_eas.add((ea + rebase_delta) & UINT64_MASK)
        if not slot_eas:
            with self._segments_lock:
                self._cfg_guard_eas_cache = frozenset()
            return frozenset()

        ptr_size = 8
        raw_dd = self.get_file_info_field("data_directories") if "data_directories" in fi_cols else None
        dd = parse_json_safe(raw_dd)
        pe_hdr_raw = self.get_file_info_field("pe_header_blob") if "pe_header_blob" in fi_cols else None
        pe_hdr = bytes(pe_hdr_raw) if pe_hdr_raw is not None else None
        if isinstance(dd, dict):
            if dd.get("machine") in (0x014C, 0x01C0, 0x01C4) or dd.get("is_pe32_plus") is False:
                ptr_size = 4
        elif pe_hdr and len(pe_hdr) >= 0x40:
            e_lfanew = int.from_bytes(pe_hdr[0x3C:0x40], "little", signed=False)
            if (
                e_lfanew + 26 <= len(pe_hdr)
                and pe_hdr[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
            ):
                opt_magic = int.from_bytes(
                    pe_hdr[e_lfanew + 24 : e_lfanew + 26],
                    "little",
                    signed=False,
                )
                if opt_magic == 0x10B:
                    ptr_size = 4

        targets: set[int] = set()
        unresolved_slots: set[int] = set()
        for slot_ea in slot_eas:
            raw = self.read_segment_bytes(slot_ea, ptr_size)
            if raw is not None and len(raw) == ptr_size:
                target_ea = int.from_bytes(raw, "little", signed=False)
                if target_ea != 0:
                    targets.add(target_ea)
            else:
                unresolved_slots.add(slot_ea)

        if unresolved_slots and self._has_table(FUNCTIONS_TABLE):
            query = (
                f"SELECT * FROM {FUNCTIONS_TABLE} "
                "WHERE inbound_xrefs IS NOT NULL AND inbound_xrefs != '' "
                "AND inbound_xrefs NOT LIKE '[]%' AND inbound_xrefs NOT LIKE 'null%'"
            )
            for func in self._fetch_all_functions(query, ()):
                f_ea = func.start_address
                if f_ea is None:
                    continue
                xrefs = parse_json_safe(func.inbound_xrefs)
                if not isinstance(xrefs, list):
                    continue
                for xr in xrefs:
                    if isinstance(xr, dict) and to_unsigned_ea(xr.get("source_ea")) in unresolved_slots:
                        targets.add(f_ea)
                        break

        resolved = frozenset(targets)
        with self._segments_lock:
            self._cfg_guard_eas_cache = resolved
        return resolved

    def get_function_by_address(self, ea: int | str) -> Optional[FunctionRecord]:
        """Look up a function by exact start effective address across v1-v4 DBs."""
        ea_u64 = to_unsigned_ea(ea)
        if ea_u64 is None:
            return None
        ea_s64 = to_sqlite_int64(ea_u64)
        cols = self._get_function_columns()
        if "function_address" in cols:
            query = (
                f"SELECT * FROM {FUNCTIONS_TABLE} "
                "WHERE function_address = ? ORDER BY function_id LIMIT 1"
            )
            return self._fetch_one_function(query, (ea_s64,))
        query = f"SELECT * FROM {FUNCTIONS_TABLE} WHERE function_id = ?"
        return self._fetch_one_function(query, (ea_s64,))

    def get_function_containing_ea(self, ea: int | str) -> Optional[FunctionRecord]:
        """Return the narrowest function whose ``[start_ea, end_ea)`` contains *ea*."""
        ea_u64 = to_unsigned_ea(ea)
        if ea_u64 is None:
            return None
        cols = self._get_function_columns()
        if "function_address" not in cols or "function_end_address" not in cols:
            return self.get_function_by_address(ea_u64)
        ea_s64 = to_sqlite_int64(ea_u64)
        query = (
            f"SELECT * FROM {FUNCTIONS_TABLE} "
            "WHERE function_address IS NOT NULL "
            "AND function_end_address IS NOT NULL "
            "AND ("
            "(function_address <= function_end_address "
            "AND function_address <= ? AND ? < function_end_address) "
            "OR "
            "(function_address > function_end_address "
            "AND (? >= function_address OR ? < function_end_address))"
            ")"
        )
        candidates = self._fetch_all_functions(
            query, (ea_s64, ea_s64, ea_s64, ea_s64)
        )
        matches: list[tuple[int, int, FunctionRecord]] = []
        for rec in candidates:
            if rec.function_address is None or rec.function_end_address is None:
                continue
            eff_end = _normalize_end_ea(
                rec.function_address,
                rec.function_end_address,
                rec.function_size,
            )
            if rec.function_address <= ea_u64 < eff_end:
                matches.append(
                    (eff_end - rec.function_address, rec.function_address, rec)
                )
        if not matches:
            return None
        matches.sort(key=lambda item: (item[0], item[1], item[2].function_id))
        return matches[0][2]

    def get_function_xrefs(
        self,
        *,
        source_id: Optional[int] = None,
        target_id: Optional[int] = None,
        target_name: Optional[str] = None,
        direction: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Query normalized cross-references from the ``function_xrefs`` table.

        Returns ``[]`` when the ``function_xrefs`` table is absent.
        """
        if not self._has_table(FUNCTION_XREFS_TABLE):
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if source_id is not None:
            clauses.append("source_id = ?")
            params.append(to_sqlite_int64(source_id))
        if target_id is not None:
            clauses.append("target_id = ?")
            params.append(to_sqlite_int64(target_id))
        if target_name is not None:
            clauses.append("target_name = ? COLLATE NOCASE")
            params.append(target_name)
        if direction is not None:
            norm_dir = direction.strip().lower()
            if norm_dir not in ("inbound", "outbound"):
                raise ValueError(
                    f"Invalid direction {direction!r}; expected 'inbound' or 'outbound'"
                )
            clauses.append("direction = ?")
            params.append(norm_dir)

        query = f"SELECT * FROM {FUNCTION_XREFS_TABLE}"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY rowid"
        rows = self._fetch_rows(query, params)
        result: list[dict[str, Any]] = []
        for row in rows:
            cols = set(row.keys())
            result.append({
                "id": (
                    int(row["id"])
                    if "id" in cols and row["id"] is not None
                    else None
                ),
                "source_id": (
                    to_unsigned_ea(row["source_id"])
                    if "source_id" in cols
                    else None
                ),
                "target_id": (
                    to_unsigned_ea(row["target_id"])
                    if "target_id" in cols
                    else None
                ),
                "target_name": (
                    row["target_name"] or ""
                    if "target_name" in cols
                    else ""
                ),
                "target_module": (
                    row["target_module"] if "target_module" in cols else None
                ),
                "function_type": (
                    int(row["function_type"])
                    if "function_type" in cols and row["function_type"] is not None
                    else 0
                ),
                "xref_type": row["xref_type"] if "xref_type" in cols else None,
                "direction": (
                    row["direction"] or "" if "direction" in cols else ""
                ),
            })
        return result

    def get_function_by_id(self, function_id: int) -> Optional[FunctionRecord]:
        query = f"SELECT * FROM {FUNCTIONS_TABLE} WHERE function_id = ?"
        return self._fetch_one_function(query, (function_id,))

    def get_function_by_name(self, name: str, case_insensitive: bool = True) -> list[FunctionRecord]:
        if case_insensitive:
            query = f"SELECT * FROM {FUNCTIONS_TABLE} WHERE function_name = ? COLLATE NOCASE"
        else:
            query = f"SELECT * FROM {FUNCTIONS_TABLE} WHERE function_name = ?"
        return self._fetch_all_functions(query, (name,))

    def get_function_by_mangled_name(self, name: str, case_insensitive: bool = True) -> list[FunctionRecord]:
        if case_insensitive:
            query = f"SELECT * FROM {FUNCTIONS_TABLE} WHERE mangled_name = ? COLLATE NOCASE"
        else:
            query = f"SELECT * FROM {FUNCTIONS_TABLE} WHERE mangled_name = ?"
        return self._fetch_all_functions(query, (name,))

    def search_functions_by_signature(
        self,
        pattern: str,
        case_insensitive: bool = True,
    ) -> list[FunctionRecord]:
        if case_insensitive:
            query = (
                f"SELECT * FROM {FUNCTIONS_TABLE} "
                "WHERE function_signature LIKE ? COLLATE NOCASE"
            )
        else:
            query = f"SELECT * FROM {FUNCTIONS_TABLE} WHERE function_signature LIKE ?"
        return self._fetch_all_functions(query, (pattern,))

    def get_all_functions(self, limit: Optional[int] = None, offset: Optional[int] = None) -> list[FunctionRecord]:
        query = f"SELECT * FROM {FUNCTIONS_TABLE} ORDER BY function_id"
        params: list[Any] = []
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
            if offset is not None:
                query += " OFFSET ?"
                params.append(offset)
        elif offset is not None:
            query += " LIMIT -1 OFFSET ?"
            params.append(offset)
        return self._fetch_all_functions(query, params)

    def count_functions(self) -> int:
        query = f"SELECT COUNT(*) AS count FROM {FUNCTIONS_TABLE}"
        rows = self._fetch_rows(query, ())
        if not rows:
            return 0
        return int(rows[0]["count"])

    def _allowed_function_order_columns(self) -> set[str]:
        allowed = {
            "function_id",
            "function_name",
            "function_signature",
            "mangled_name",
            "created_at",
        }
        func_cols = self._get_function_columns()
        for v3_col in (
            "function_address",
            "function_end_address",
            "function_size",
            "function_flags",
        ):
            if v3_col in func_cols:
                allowed.add(v3_col)
        return allowed

    def search_functions(
        self,
        name_contains: Optional[str] = None,
        signature_contains: Optional[str] = None,
        has_decompiled_code: Optional[bool] = None,
        has_dangerous_apis: Optional[bool] = None,
        case_insensitive: bool = True,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        order_by: str = "function_id",
        ascending: bool = True,
    ) -> list[FunctionRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        allowed_order = self._allowed_function_order_columns()
        if order_by not in allowed_order:
            raise ValueError(
                f"Invalid order_by column: {order_by!r}. "
                f"Allowed: {sorted(allowed_order)}"
            )

        if name_contains:
            if case_insensitive:
                clauses.append("function_name LIKE ? COLLATE NOCASE" + _LIKE_ESCAPE)
            else:
                clauses.append("function_name LIKE ?" + _LIKE_ESCAPE)
            params.append(f"%{_escape_like(name_contains)}%")
        if signature_contains:
            if case_insensitive:
                clauses.append("function_signature LIKE ? COLLATE NOCASE" + _LIKE_ESCAPE)
            else:
                clauses.append("function_signature LIKE ?" + _LIKE_ESCAPE)
            params.append(f"%{_escape_like(signature_contains)}%")
        if has_decompiled_code is True:
            clauses.append(f"({DECOMPILATION_FAILURE_SQL_FILTER})")
        elif has_decompiled_code is False:
            clauses.append(f"({DECOMPILATION_FAILURE_SQL_MATCH})")
        if has_dangerous_apis is True:
            clauses.append(
                "dangerous_api_calls IS NOT NULL AND dangerous_api_calls != '' "
                "AND dangerous_api_calls NOT LIKE '[]%' "
                "AND dangerous_api_calls NOT LIKE 'null%'"
            )
        elif has_dangerous_apis is False:
            clauses.append(
                "(dangerous_api_calls IS NULL OR dangerous_api_calls = '' "
                "OR dangerous_api_calls LIKE '[]%' OR dangerous_api_calls LIKE 'null%')"
            )

        query = f"SELECT * FROM {FUNCTIONS_TABLE}"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        direction = "ASC" if ascending else "DESC"
        query += f" ORDER BY {order_by} {direction}"
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
            if offset is not None:
                query += " OFFSET ?"
                params.append(offset)
        elif offset is not None:
            query += " LIMIT -1 OFFSET ?"
            params.append(offset)
        return self._fetch_all_functions(query, params)

    def iter_functions(
        self,
        *,
        batch_size: int = 500,
        start_offset: int = 0,
        order_by: str = "function_id",
        ascending: bool = True,
    ) -> Iterable[FunctionRecord]:
        """Stream functions in batches to avoid large full-table loads."""
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        offset = max(0, int(start_offset))
        while True:
            batch = self.search_functions(
                limit=batch_size,
                offset=offset,
                order_by=order_by,
                ascending=ascending,
            )
            if not batch:
                break
            for record in batch:
                yield record
            if len(batch) < batch_size:
                break
            offset += batch_size

    def get_function_names(self) -> list[str]:
        query = f"SELECT function_name FROM {FUNCTIONS_TABLE} WHERE function_name IS NOT NULL"
        rows = self._fetch_rows(query, ())
        return [row["function_name"] for row in rows]

    def get_outbound_xrefs_only(self) -> list[sqlite3.Row]:
        """Fetch only function_id and simple_outbound_xrefs for every function.

        Returns raw ``sqlite3.Row`` objects.  This is orders of magnitude
        faster than ``get_all_functions()`` because it skips the large
        decompiled_code, assembly_code, and all other JSON blob columns.
        Use this for dependency-graph construction that only needs xref data.
        """
        query = (
            f"SELECT function_id, simple_outbound_xrefs FROM {FUNCTIONS_TABLE} "
            "WHERE simple_outbound_xrefs IS NOT NULL "
            "AND simple_outbound_xrefs != '' "
            "AND simple_outbound_xrefs != '[]' "
            "ORDER BY function_id"
        )
        return self._fetch_rows(query, ())

    _SLIM_COLUMNS = (
        "function_id", "function_name", "function_signature",
        "decompiled_code", "assembly_code",
        "simple_outbound_xrefs", "simple_inbound_xrefs", "string_literals",
    )

    def get_decompiled_functions_slim(self) -> list[sqlite3.Row]:
        """Fetch only decompiled functions with a targeted column set.

        Returns raw ``sqlite3.Row`` objects with columns: function_id,
        function_name, function_signature, decompiled_code, assembly_code,
        simple_outbound_xrefs, simple_inbound_xrefs, string_literals.

        This avoids loading large unused columns (outbound_xrefs,
        inbound_xrefs, vtable_contexts, global_var_accesses, etc.)
        that can dominate memory for module-wide scans.
        """
        cols = ", ".join(self._SLIM_COLUMNS)
        query = (
            f"SELECT {cols} FROM {FUNCTIONS_TABLE} "
            f"WHERE {DECOMPILATION_FAILURE_SQL_FILTER} "
            "ORDER BY function_id"
        )
        return self._fetch_rows(query, ())

    def search_by_json_field(
        self,
        field: str,
        value: str,
        case_insensitive: bool = True,
    ) -> list[FunctionRecord]:
        """Search functions where a JSON text column contains *value* via LIKE pre-filter.

        Only columns that store JSON text are allowed.  The query applies a
        SQL ``LIKE`` pre-filter on the raw column text and returns full
        ``FunctionRecord`` objects so callers can do precise post-filtering
        with ``parse_json_safe``.
        """
        allowed_json_fields = {
            "string_literals",
            "simple_outbound_xrefs",
            "simple_inbound_xrefs",
            "vtable_contexts",
            "dangerous_api_calls",
            "global_var_accesses",
            "loop_analysis",
            "stack_frame",
            "inbound_xrefs",
            "outbound_xrefs",
        }
        if field not in allowed_json_fields:
            raise ValueError(f"Invalid JSON field: {field}")
        collate = " COLLATE NOCASE" if case_insensitive else ""
        query = (
            f"SELECT * FROM {FUNCTIONS_TABLE} "
            f"WHERE {field} IS NOT NULL AND {field} != '' "
            f"AND {field} NOT LIKE 'null%' AND {field} NOT LIKE '[]%' "
            f"AND {field} LIKE ?{collate}{_LIKE_ESCAPE}"
        )
        return self._fetch_all_functions(query, (f"%{_escape_like(value)}%",))

    def get_functions_by_ids(self, ids: list[int]) -> list[FunctionRecord]:
        """Batch-load functions by ID list.

        Returns one ``FunctionRecord`` per matching ID.  Missing IDs are
        silently skipped.  Order follows the database rowid, not input order.

        Large lists are chunked to stay within SQLite's variable limit.
        """
        if not ids:
            return []
        if len(ids) <= _SQL_VAR_BATCH:
            placeholders = ",".join("?" for _ in ids)
            query = (
                f"SELECT * FROM {FUNCTIONS_TABLE} "
                f"WHERE function_id IN ({placeholders})"
            )
            return self._fetch_all_functions(query, ids)
        results: list[FunctionRecord] = []
        for i in range(0, len(ids), _SQL_VAR_BATCH):
            chunk = ids[i : i + _SQL_VAR_BATCH]
            placeholders = ",".join("?" for _ in chunk)
            query = (
                f"SELECT * FROM {FUNCTIONS_TABLE} "
                f"WHERE function_id IN ({placeholders})"
            )
            results.extend(self._fetch_all_functions(query, chunk))
        return results

    def get_functions_by_id_range(
        self, start_id: int, end_id: int
    ) -> list[FunctionRecord]:
        """Load functions whose ``function_id`` falls within *[start_id, end_id]*.

        Both bounds are inclusive.  Returns records ordered by ``function_id``.
        """
        query = (
            f"SELECT * FROM {FUNCTIONS_TABLE} "
            "WHERE function_id BETWEEN ? AND ? "
            "ORDER BY function_id"
        )
        return self._fetch_all_functions(query, (start_id, end_id))

    def get_functions_by_names(
        self,
        names: list[str],
        case_insensitive: bool = True,
    ) -> dict[str, list[FunctionRecord]]:
        """Batch-load functions by a list of names.

        Returns ``{name: [matching records]}`` with one entry per input name.
        Names that match no function still appear with an empty list.

        Large lists are chunked to stay within SQLite's variable limit.
        """
        if not names:
            return {}
        collate = " COLLATE NOCASE" if case_insensitive else ""
        all_records: list[FunctionRecord] = []
        for i in range(0, len(names), _SQL_VAR_BATCH):
            chunk = names[i : i + _SQL_VAR_BATCH]
            placeholders = ",".join("?" for _ in chunk)
            query = (
                f"SELECT * FROM {FUNCTIONS_TABLE} "
                f"WHERE function_name{collate} IN ({placeholders})"
            )
            all_records.extend(self._fetch_all_functions(query, chunk))
        result: dict[str, list[FunctionRecord]] = {n: [] for n in names}
        if case_insensitive:
            lower_to_originals: dict[str, list[str]] = {}
            for n in names:
                lower_to_originals.setdefault(n.lower(), []).append(n)
            for rec in all_records:
                fname = (rec.function_name or "").lower()
                for orig in lower_to_originals.get(fname, ()):
                    result[orig].append(rec)
        else:
            name_set = set(names)
            for rec in all_records:
                fname = rec.function_name or ""
                if fname in name_set:
                    result[fname].append(rec)
        return result

    # Primitive / keyword names that the decompiler's vtable reconstruction
    # produces as false-positive "class" names.
    _VTABLE_NOISE = frozenset({
        "void", "bool", "long", "unsigned", "char", "int", "short",
        "float", "double", "const", "class", "struct", "enum", "union",
        "signed", "wchar_t", "__int64", "__int32", "__int16", "__int8",
    })

    def get_vtable_classes(self) -> dict[str, list[int]]:
        """Extract class names from ``vtable_contexts`` across all functions.

        Returns a mapping of ``{class_name: [function_id, ...]}`` built by
        validating every non-empty ``vtable_contexts`` JSON blob via
        :func:`parse_vtable_context_classes`. Function IDs are deduplicated
        per class while preserving table order.
        """
        query = (
            f"SELECT function_id, vtable_contexts FROM {FUNCTIONS_TABLE} "
            "WHERE vtable_contexts IS NOT NULL AND vtable_contexts != '' "
            "AND vtable_contexts NOT LIKE '[]%' "
            "AND vtable_contexts NOT LIKE 'null%'"
        )
        rows = self._fetch_rows(query, ())
        classes: dict[str, list[int]] = {}
        seen_per_class: dict[str, set[int]] = {}
        for row in rows:
            fid = row["function_id"]
            for cls_name in parse_vtable_context_classes(row["vtable_contexts"]):
                seen_ids = seen_per_class.setdefault(cls_name, set())
                if fid not in seen_ids:
                    seen_ids.add(fid)
                    classes.setdefault(cls_name, []).append(fid)
        return classes

    def get_dangerous_api_ranking(
        self, limit: int = 20
    ) -> list[tuple[FunctionRecord, int]]:
        """Return functions ranked by number of dangerous API calls (descending).

        Each result is a ``(FunctionRecord, api_count)`` tuple.  Uses
        ``json_array_length`` when the SQLite build supports it, otherwise
        falls back to Python-side counting.
        """
        from .records import parse_json_safe

        _HAS_DANGEROUS = (
            "dangerous_api_calls IS NOT NULL AND dangerous_api_calls != '' "
            "AND dangerous_api_calls NOT LIKE '[]%' "
            "AND dangerous_api_calls NOT LIKE 'null%'"
        )
        try:
            query = (
                f"SELECT *, json_array_length(dangerous_api_calls) AS api_cnt "
                f"FROM {FUNCTIONS_TABLE} "
                f"WHERE {_HAS_DANGEROUS} "
                "ORDER BY api_cnt DESC LIMIT ?"
            )
            rows = self._fetch_rows(query, (limit,))
            return [
                (self._row_to_function(row), int(row["api_cnt"]))
                for row in rows
            ]
        except RuntimeError as exc:
            if "json_array_length" not in str(exc).lower():
                raise
            query = (
                f"SELECT * FROM {FUNCTIONS_TABLE} WHERE {_HAS_DANGEROUS}"
            )
            records = self._fetch_all_functions(query, ())
            ranked: list[tuple[FunctionRecord, int]] = []
            for rec in records:
                apis = parse_json_safe(rec.dangerous_api_calls)
                cnt = len(apis) if isinstance(apis, list) else 0
                if cnt > 0:
                    ranked.append((rec, cnt))
            ranked.sort(key=lambda t: t[1], reverse=True)
            return ranked[:limit]

    def compute_stats(self) -> dict[str, Any]:
        """Return aggregated metrics from the functions table in a single query.

        Unlike ``function_index.compute_stats`` (which operates on the
        pre-built JSON index), this queries the database directly and
        returns authoritative counts.
        """
        query = (
            f"SELECT "
            f"COUNT(*) AS total_functions, "
            f"SUM(CASE WHEN {DECOMPILATION_FAILURE_SQL_FILTER} THEN 1 ELSE 0 END) AS decompiled_count, "
            f"SUM(CASE WHEN dangerous_api_calls IS NOT NULL "
            f"AND dangerous_api_calls != '' "
            f"AND dangerous_api_calls NOT LIKE '[]%' "
            f"AND dangerous_api_calls NOT LIKE 'null%' THEN 1 ELSE 0 END) AS dangerous_api_count, "
            f"SUM(CASE WHEN vtable_contexts IS NOT NULL "
            f"AND vtable_contexts != '' "
            f"AND vtable_contexts NOT LIKE '[]%' "
            f"AND vtable_contexts NOT LIKE 'null%' THEN 1 ELSE 0 END) AS vtable_function_count, "
            f"SUM(CASE WHEN assembly_code IS NOT NULL "
            f"AND assembly_code != '' THEN 1 ELSE 0 END) AS has_assembly_count "
            f"FROM {FUNCTIONS_TABLE}"
        )
        rows = self._fetch_rows(query, ())
        if not rows:
            return {
                "total_functions": 0,
                "decompiled_count": 0,
                "dangerous_api_count": 0,
                "vtable_function_count": 0,
                "has_assembly_count": 0,
            }
        row = rows[0]
        return {
            "total_functions": int(row["total_functions"] or 0),
            "decompiled_count": int(row["decompiled_count"] or 0),
            "dangerous_api_count": int(row["dangerous_api_count"] or 0),
            "vtable_function_count": int(row["vtable_function_count"] or 0),
            "has_assembly_count": int(row["has_assembly_count"] or 0),
        }

    def get_functions_with_module_info(
        self,
        ids: Optional[list[int]] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> list[FunctionWithModuleInfo]:
        """JOIN functions with file_info in a single query.

        Returns ``FunctionWithModuleInfo`` records that combine each function
        with key module-level metadata (module name, description, version,
        company).  Since ``file_info`` always contains exactly one row the
        join is an implicit cross join.
        """
        query = (
            f"SELECT f.*, "
            f"fi.file_name AS _module_name, "
            f"fi.file_description AS _file_description, "
            f"fi.file_version AS _file_version, "
            f"fi.company_name AS _company_name "
            f"FROM {FUNCTIONS_TABLE} f, {FILE_INFO_TABLE} fi"
        )
        params_list: list[Any] = []
        if ids is not None:
            if not ids:
                return []
            placeholders = ",".join("?" for _ in ids)
            query += f" WHERE f.function_id IN ({placeholders})"
            params_list.extend(ids)
        query += " ORDER BY f.function_id"
        if limit is not None:
            query += " LIMIT ?"
            params_list.append(limit)
            if offset is not None:
                query += " OFFSET ?"
                params_list.append(offset)
        elif offset is not None:
            query += " LIMIT -1 OFFSET ?"
            params_list.append(offset)

        rows = self._fetch_rows(query, params_list)
        results: list[FunctionWithModuleInfo] = []
        for row in rows:
            func = self._row_to_function(row)
            results.append(FunctionWithModuleInfo(
                function=func,
                module_name=row["_module_name"],
                file_description=row["_file_description"],
                file_version=row["_file_version"],
                company_name=row["_company_name"],
            ))
        return results

    def get_functions_paginated(
        self,
        page: int = 1,
        page_size: int = 100,
        has_decompiled_code: Optional[bool] = None,
        has_dangerous_apis: Optional[bool] = None,
        name_contains: Optional[str] = None,
        order_by: str = "function_id",
        ascending: bool = True,
    ) -> "Page[FunctionRecord]":
        """Paginated function query with filters and sorting.

        Returns a ``Page`` of ``FunctionRecord`` objects including total
        count, page metadata, and navigation helpers.

        ``order_by`` is validated against an allowlist of column names.
        """
        _ALLOWED_ORDER = self._allowed_function_order_columns()
        if order_by not in _ALLOWED_ORDER:
            raise ValueError(
                f"Invalid order_by column: {order_by!r}. "
                f"Allowed: {sorted(_ALLOWED_ORDER)}"
            )
        if page < 1:
            page = 1
        if page_size < 1:
            page_size = 100

        clauses: list[str] = []
        params: list[Any] = []
        if name_contains:
            clauses.append("function_name LIKE ? COLLATE NOCASE" + _LIKE_ESCAPE)
            params.append(f"%{_escape_like(name_contains)}%")
        if has_decompiled_code is True:
            clauses.append(f"({DECOMPILATION_FAILURE_SQL_FILTER})")
        elif has_decompiled_code is False:
            clauses.append(f"({DECOMPILATION_FAILURE_SQL_MATCH})")
        if has_dangerous_apis is True:
            clauses.append(
                "dangerous_api_calls IS NOT NULL AND dangerous_api_calls != '' "
                "AND dangerous_api_calls NOT LIKE '[]%' "
                "AND dangerous_api_calls NOT LIKE 'null%'"
            )
        elif has_dangerous_apis is False:
            clauses.append(
                "(dangerous_api_calls IS NULL OR dangerous_api_calls = '' "
                "OR dangerous_api_calls LIKE '[]%' OR dangerous_api_calls LIKE 'null%')"
            )

        where = ""
        if clauses:
            where = " WHERE " + " AND ".join(clauses)

        count_query = f"SELECT COUNT(*) AS c FROM {FUNCTIONS_TABLE}{where}"
        count_rows = self._fetch_rows(count_query, params)
        total = int(count_rows[0]["c"]) if count_rows else 0

        direction = "ASC" if ascending else "DESC"
        offset_val = (page - 1) * page_size
        data_query = (
            f"SELECT * FROM {FUNCTIONS_TABLE}{where} "
            f"ORDER BY {order_by} {direction} LIMIT ? OFFSET ?"
        )
        data_params = params + [page_size, offset_val]
        items = self._fetch_all_functions(data_query, data_params)

        return Page(items=items, total=total, page=page, page_size=page_size)

    def get_functions_by_vtable_class(self) -> dict[str, list[FunctionRecord]]:
        """Group functions by vtable class name, returning full records.

        Enhances :meth:`get_vtable_classes` by returning complete
        ``FunctionRecord`` objects instead of bare IDs, using a single
        batch fetch after collecting the ID-to-class mapping.
        """
        class_to_ids = self.get_vtable_classes()
        if not class_to_ids:
            return {}
        all_ids = list({fid for ids in class_to_ids.values() for fid in ids})
        func_map = {f.function_id: f for f in self.get_functions_by_ids(all_ids)}
        result: dict[str, list[FunctionRecord]] = {}
        for cls, ids in class_to_ids.items():
            funcs = [func_map[fid] for fid in ids if fid in func_map]
            if funcs:
                result[cls] = funcs
        return result

    def execute_query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        """Execute a read-only SQL query with defense-in-depth validation.

        Raises :class:`ValueError` if the SQL contains write/DDL
        keywords (``INSERT``, ``UPDATE``, ``DELETE``, ``DROP``, etc.).
        The database connection is already read-only at the VFS and
        PRAGMA level, but this provides an earlier, clearer error.

        For unrestricted internal queries, use :meth:`_execute_query_raw`.
        For strict SELECT-only access, prefer :meth:`execute_safe_select`.
        """
        _validate_readonly_sql(sql)
        return self._fetch_rows(sql, params)

    def execute_safe_select(
        self, sql: str, params: Iterable[Any] = ()
    ) -> list[sqlite3.Row]:
        """Execute a SELECT-only query with strict validation.

        Raises :class:`ValueError` if the statement does not start with
        ``SELECT`` or contains disallowed write/DDL keywords.
        """
        stripped = sql.strip()
        if not stripped.upper().startswith("SELECT"):
            raise ValueError(
                "Only SELECT statements are allowed through execute_safe_select(). "
                f"Got: {stripped[:40]!r}..."
            )
        _validate_readonly_sql(stripped)
        return self._fetch_rows(sql, params)

    def _execute_query_raw(
        self, sql: str, params: Iterable[Any] = ()
    ) -> list[sqlite3.Row]:
        """Execute SQL without application-level validation (internal use).

        The connection-level protections (read-only URI mode and
        ``PRAGMA query_only = ON``) still apply.  Prefer
        :meth:`execute_query` or :meth:`execute_safe_select` for any
        caller-supplied SQL.
        """
        return self._fetch_rows(sql, params)

    def _ensure_open(self) -> None:
        if self._conn is not None:
            return
        with self._open_lock:
            if self._conn is not None:
                return
            uri = self._make_readonly_uri(self._db_path)
            try:
                self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
                self._conn.row_factory = sqlite3.Row
                self._conn.execute("PRAGMA query_only = ON")
                self._conn.execute("PRAGMA busy_timeout = 5000")
            except sqlite3.Error as e:
                self._conn = None
                raise RuntimeError(f"Failed to open analysis DB {self._db_path}: {e}") from e
            self._validate_schema_version()

    def _validate_schema_version(self) -> None:
        """Warn if the DB schema is newer than what this helper expects."""
        db_path_str = str(self._db_path)
        with _VALIDATED_PATHS_LOCK:
            if db_path_str in _VALIDATED_PATHS:
                return

        assert self._conn is not None
        try:
            with self._query_lock:
                row = self._conn.execute(
                    f"SELECT MAX(version) FROM {SCHEMA_VERSION_TABLE}"
                ).fetchone()
        except sqlite3.OperationalError:
            with _VALIDATED_PATHS_LOCK:
                _VALIDATED_PATHS.add(db_path_str)
            return

        if row and row[0] is not None:
            version = int(row[0])
            if version not in ACCEPTED_SCHEMA_VERSIONS:
                if version > LATEST_KNOWN_SCHEMA_VERSION:
                    warnings.warn(
                        f"DB schema version {version} > latest known "
                        f"{LATEST_KNOWN_SCHEMA_VERSION}. "
                        "Some queries may not work correctly.",
                        stacklevel=3,
                    )
                else:
                    warnings.warn(
                        f"DB schema version {version} is below the minimum "
                        f"accepted {min(ACCEPTED_SCHEMA_VERSIONS)}. "
                        "Some queries may not work correctly.",
                        stacklevel=3,
                    )
        with _VALIDATED_PATHS_LOCK:
            _VALIDATED_PATHS.add(db_path_str)

    def _fetch_rows(self, query: str, params: Iterable[Any]) -> list[sqlite3.Row]:
        self._ensure_open()
        assert self._conn is not None
        with self._query_lock:
            try:
                cursor = self._conn.execute(query, tuple(params))
                return cursor.fetchall()
            except sqlite3.Error as e:
                raise RuntimeError(f"Query failed on analysis DB {self._db_path}: {e}") from e

    def _fetch_one_file_info(self, query: str, params: Iterable[Any]) -> Optional[FileInfoRecord]:
        rows = self._fetch_rows(query, params)
        if not rows:
            return None
        return self._row_to_file_info(rows[0])

    def _fetch_one_function(self, query: str, params: Iterable[Any]) -> Optional[FunctionRecord]:
        rows = self._fetch_rows(query, params)
        if not rows:
            return None
        return self._row_to_function(rows[0])

    def _fetch_all_functions(self, query: str, params: Iterable[Any]) -> list[FunctionRecord]:
        rows = self._fetch_rows(query, params)
        return [self._row_to_function(row) for row in rows]

    @staticmethod
    def _row_to_file_info(row: sqlite3.Row) -> FileInfoRecord:
        cols = set(row.keys())
        raw_blob = row["pe_header_blob"] if "pe_header_blob" in cols else None
        return FileInfoRecord(
            file_path=row["file_path"],
            base_dir=row["base_dir"],
            file_name=row["file_name"],
            file_extension=row["file_extension"],
            file_size_bytes=row["file_size_bytes"],
            md5_hash=row["md5_hash"],
            sha256_hash=row["sha256_hash"],
            imports=row["imports"],
            exports=row["exports"],
            entry_point=row["entry_point"],
            file_version=row["file_version"],
            product_version=row["product_version"],
            company_name=row["company_name"],
            file_description=row["file_description"],
            internal_name=row["internal_name"],
            original_filename=row["original_filename"],
            legal_copyright=row["legal_copyright"],
            product_name=row["product_name"],
            time_date_stamp_str=row["time_date_stamp_str"],
            file_modified_date_str=row["file_modified_date_str"],
            sections=row["sections"],
            pdb_path=row["pdb_path"],
            rich_header=row["rich_header"],
            tls_callbacks=row["tls_callbacks"],
            is_net_assembly=row["is_net_assembly"],
            clr_metadata=row["clr_metadata"],
            idb_cache_path=row["idb_cache_path"],
            dll_characteristics=row["dll_characteristics"],
            security_features=row["security_features"],
            exception_info=row["exception_info"],
            load_config=row["load_config"],
            analysis_timestamp=row["analysis_timestamp"],
            pe_image_base=to_unsigned_ea(row["pe_image_base"]) if "pe_image_base" in cols else None,
            ida_image_base=to_unsigned_ea(row["ida_image_base"]) if "ida_image_base" in cols else None,
            pe_header_blob=bytes(raw_blob) if raw_blob is not None else None,
            data_directories=row["data_directories"] if "data_directories" in cols else None,
            tls_directory=row["tls_directory"] if "tls_directory" in cols else None,
        )

    def _row_to_function(self, row: sqlite3.Row) -> FunctionRecord:
        """Map a sqlite3.Row to a FunctionRecord.

        On v3 DBs the functions table has four additional columns
        that are absent on v1. This method introspects the cached
        column set and passes the v3 values when present.
        """
        cols = self._get_function_columns()
        address_present = "function_address" in cols
        return FunctionRecord(
            function_id=row["function_id"],
            function_signature=row["function_signature"],
            function_signature_extended=row["function_signature_extended"],
            mangled_name=row["mangled_name"],
            function_name=row["function_name"],
            assembly_code=row["assembly_code"],
            decompiled_code=row["decompiled_code"],
            inbound_xrefs=row["inbound_xrefs"],
            outbound_xrefs=row["outbound_xrefs"],
            simple_inbound_xrefs=row["simple_inbound_xrefs"],
            simple_outbound_xrefs=row["simple_outbound_xrefs"],
            vtable_contexts=row["vtable_contexts"],
            global_var_accesses=row["global_var_accesses"],
            dangerous_api_calls=row["dangerous_api_calls"],
            string_literals=row["string_literals"],
            stack_frame=row["stack_frame"],
            loop_analysis=row["loop_analysis"],
            analysis_errors=row["analysis_errors"],
            created_at=row["created_at"],
            function_address=(
                to_unsigned_ea(row["function_address"]) if address_present else None
            ),
            function_end_address=(
                to_unsigned_ea(row["function_end_address"])
                if "function_end_address" in cols
                else None
            ),
            function_size=row["function_size"] if "function_size" in cols else None,
            function_flags=row["function_flags"] if "function_flags" in cols else None,
            function_address_column_present=address_present,
        )

    @staticmethod
    def _make_readonly_uri(db_path: Path) -> str:
        posix_path = db_path.as_posix()
        return f"file:{posix_path}?mode=ro"

    @staticmethod
    def _resolve_db_path(db_path: str | Path) -> Path:
        resolved = Path(db_path).expanduser().resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"Database not found at {resolved}")
        return resolved


def open_individual_analysis_db(db_path: str | Path) -> IndividualAnalysisDB:
    return IndividualAnalysisDB(db_path=db_path)

