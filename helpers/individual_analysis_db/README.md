Individual Analysis DB Helper
=============================

This helper module provides read-only access to a single per-binary DeepExtract
SQLite database (the files under `extracted_dbs/` like `cmd_exe_*.db`).

Quick start
-----------

Import from the package (preferred):

```python
from helpers.individual_analysis_db import open_individual_analysis_db

with open_individual_analysis_db("extracted_dbs/cmd_exe_6d109a3a00.db") as db:
    info = db.get_file_info()
    if info:
        print(info.file_name, info.parsed_security_features)
```

You can also import from the top-level `helpers` package:

```python
from helpers import IndividualAnalysisDB

db = IndividualAnalysisDB("extracted_dbs/adhsvc_dll_0e0a775480dde550.db")
try:
    functions = db.search_functions(name_contains="Create", has_decompiled=True)
    for func in functions:
        print(func.function_name, hex(func.start_address or 0), func.parsed_dangerous_api_calls)
finally:
    db.close()
```

API overview
------------

Classes:
- `IndividualAnalysisDB` -- read-only DB wrapper and query methods (`?mode=ro` + `PRAGMA query_only = ON`).
- `FileInfoRecord` -- row in the `file_info` table (including Schema v4 `pe_image_base`, `ida_image_base`, `pe_header_blob`, `data_directories`, `tls_directory`, `parsed_data_directories`, `parsed_tls_directory`).
- `FunctionRecord` -- row in the `functions` table (including v3/v4 unsigned `function_address`, `function_end_address`, `function_size`, `function_flags`, and `start_address`).

Common queries:
- `get_file_info() -> FileInfoRecord | None`
- `get_file_info_field(field_name: str) -> Any`
- `get_imports() -> list[dict]` -- flat PE import rows (v3/v4 `imports` table with `UNIQUE(module_name, mangled_name, iat_ea)` and delay-load `.didat` `iat_ea`, or `file_info.imports` JSON fallback). Same 13 `IMPORT_ROW_KEYS` on both paths.
- `get_globals() -> list[dict]` -- `{name, address, size, section, writable, access_types}` (unsigned 64-bit `address`). Empty on v1. Includes `.idata` IAT thunks.
- `get_segments(decompress: bool = False) -> list[dict]` -- Schema v4 `segments` table (`[]` on v1–v3 DBs).
- `get_segment_at_ea(ea: int, *, decompress: bool = False) -> dict | None` -- unsigned `[0, 2^64]` segment lookup.
- `read_segment_bytes(ea: int, size: int) -> bytes | None` -- bounds-checked `zlib` segment slice (`MAX_SEGMENT_DECOMPRESS_BYTES = 512 MiB`).
- `get_function_by_id(function_id: int) -> FunctionRecord | None`
- `get_function_by_name(name: str, case_insensitive: bool = True) -> list[FunctionRecord]`
- `get_function_by_mangled_name(name: str, case_insensitive: bool = True) -> list[FunctionRecord]`
- `get_function_by_address(ea: int) -> FunctionRecord | None` -- lookup by unsigned 64-bit start EA (user and kernel x64 addresses).
- `get_function_containing_ea(ea: int) -> FunctionRecord | None` -- two's-complement SQL prefilter + unsigned `[0, 2^64]` range match.
- `get_function_xrefs(*, source_id=None, target_id=None, target_name=None, direction=None) -> list[dict]` -- query relational `function_xrefs` edges.
- `get_vtable_classes() -> dict[str, list[int]]` -- maps C++ class names (`parse_vtable_context_classes`) to deduplicated `function_id` lists (excluding `'[]%'`).
- `search_functions_by_signature(pattern: str, case_insensitive: bool = True) -> list[FunctionRecord]`
- `get_all_functions(limit: int | None = None, offset: int | None = None) -> list[FunctionRecord]`
- `count_functions() -> int`
- `search_functions(...) -> list[FunctionRecord]` -- filters `has_decompiled` via `DECOMPILATION_FAILURE_SQL_FILTER` / `DECOMPILATION_FAILURE_SQL_MATCH`
- `get_function_names() -> list[str]`
- `execute_safe_select(sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]`

Record & address helpers (`records.py`)
---------------------------------------

- `to_unsigned_ea(value)` / `to_sqlite_int64(ea)` -- convert between signed SQLite two's-complement `int64` (`>= 2^63` kernel addresses) and unsigned 64-bit EAs.
- `has_real_decompiled(code)` / `is_decompilation_failure(code)` -- reject `None`, empty strings, and all 6 Hex-Rays failure sentinel forms (`DECOMPILATION_FAILURE_EXACT` + `"Decompilation failed:"`).
- `partition_analysis_diagnostics(raw_or_list)` / `is_analysis_warning(entry)` -- separate hard extraction errors from benign `{"stage": "hexrays_warning", ...}` diagnostics.
- `parse_vtable_context_classes(vtable_contexts)` -- extract C++ classes from `rtti_vtable` and ISO C++ / MSVC ABI-validated `reconstructed_classes`.
- `is_json_sentinel_dict(obj)` -- detect `json_safety` truncation sentinel dicts (`_truncated`, `_serialization_metadata`, `_error`).

JSON fields
-----------

Many columns in `file_info` and `functions` are stored as JSON strings. Each
record provides `parsed_*` properties that return decoded JSON (or `None` if
missing/invalid). Examples:

```python
info = db.get_file_info()
imports = info.parsed_imports if info else None

func = db.get_function_by_id(123)
outbound = func.parsed_outbound_xrefs if func else None
```

Notes
-----

- Connections are opened read-only via SQLite URI `?mode=ro` with `PRAGMA query_only = ON`.
- This module does not modify the database; it is safe for concurrent readers (`reject_db_mutation` guards against write attempts).
- Schema versions `{1, 2, 3, 4}` (`ACCEPTED_SCHEMA_VERSIONS`) are accepted without warning. Only versions newer than 4 warn.
- On v3/v4-fresh DBs `function_id` is sequential and `FunctionRecord.start_address` is `to_unsigned_ea(function_address)`. On v1, `start_address` is `to_unsigned_ea(function_id)`. On v3/v4-migrated rows with a NULL address, `start_address` is `None`.
- `import_function_name(row)` / `import_source_dll(row)` are the shared name/DLL readers for flat import rows.
