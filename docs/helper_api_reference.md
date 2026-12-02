# Helper API Reference -- DeepExtractIDA Agent Analysis Runtime

This reference documents the public API for the 30+ modules in `.claude/helpers/`. These modules provide the foundational data access, analysis taxonomies, and infrastructure used by skills, agents, and commands.

## 1. Database Access

### individual_analysis_db
Provides read-only access (`?mode=ro` + `PRAGMA query_only = ON`) to per-binary analysis SQLite databases across Schema versions `{1, 2, 3, 4}`.

- **IndividualAnalysisDB**(db_path: str)
  - `get_file_info()` -> FileInfoRecord
  - `get_file_info_field(field: str)` -> Any
  - `get_imports()` -> list[dict] (`IMPORT_ROW_KEYS` 13-key flat PE import rows; v3/v4 `imports` table or `file_info.imports` JSON fallback)
  - `get_globals()` -> list[dict] (`name`, `address` unsigned 64-bit EA, `size`, `section`, `writable`, `access_types`)
  - `get_segments(decompress: bool = False)` -> list[dict] (v4 `segments` table; `[]` on pre-v4 DBs; unsigned `start_ea`/`end_ea`)
  - `get_segment_at_ea(ea: int, *, decompress: bool = False)` -> dict | None (locates segment containing unsigned 64-bit `ea`, supporting `2^63` sign wrap and `2^64` exclusive end)
  - `read_segment_bytes(ea: int, size: int)` -> bytes | None (bounds-checked `zlib` decompression capped at `MAX_SEGMENT_DECOMPRESS_BYTES = 512 MiB`)
  - `get_cfg_guard_target_eas()` -> frozenset[int] (dereferences PE `file_info.load_config` CFG/XFG indirect-call guard pointer slots via v4 `segments`, with `inbound_xrefs` `source_ea` fallback on pre-v4 DBs)
  - `get_function_by_id(func_id: int)` -> FunctionRecord | None
  - `get_function_by_name(name: str)` -> list[FunctionRecord]
  - `get_function_by_mangled_name(mangled_name: str)` -> FunctionRecord | None
  - `get_function_by_address(ea: int)` -> FunctionRecord | None (matches unsigned 64-bit start EA on v3/v4 `function_address` or v1 `function_id`)
  - `get_function_containing_ea(ea: int)` -> FunctionRecord | None (two's-complement signed SQL prefilter + unsigned `[0, 2^64]` range match across user and kernel x64 addresses)
  - `get_function_xrefs(*, source_id: int | None = None, target_id: int | None = None, target_name: str | None = None, direction: str | None = None)` -> list[dict] (queries relational `function_xrefs` table)
  - `get_vtable_classes()` -> dict[str, list[int]] (maps class names extracted via `parse_vtable_context_classes` to deduplicated `function_id` lists; skips `'[]%'`)
  - `get_functions_by_vtable_class(class_name: str)` -> list[FunctionRecord]
  - `search_functions(name_contains: str = ..., *, has_decompiled: bool | None = None, limit: int = 50, offset: int = 0)` -> list[FunctionRecord] (uses `DECOMPILATION_FAILURE_SQL_FILTER` / `DECOMPILATION_FAILURE_SQL_MATCH`)
  - `get_functions_paginated(page: int = 1, page_size: int = 100, *, order_by: str = "function_id", has_decompiled: bool | None = None)` -> Page[FunctionRecord] (allowlisted `order_by`)
  - `get_decompiled_functions_slim()` -> list[dict] (excludes all decompilation failure sentinels)
  - `compute_stats()` -> dict (counts functions, real decompilations, vtable functions excluding `'[]%'`, loops, dangerous APIs)
  - `execute_safe_select(sql: str, params: tuple = ())` -> list[sqlite3.Row]
- `open_individual_analysis_db(db_path: str | Path)` -> IndividualAnalysisDB (context manager)
- `reject_db_mutation(db_path: str | Path)` -- raises RuntimeError if a caller attempts write operations against an analysis DB
- `import_function_name(row)` / `import_source_dll(row)` -- shared readers for flat import rows
- **Record & Schema v4 / v0.9.16 Helpers (`helpers.individual_analysis_db.records`)**:
  - `to_unsigned_ea(value: Any)` -> int | None -- converts signed SQLite two's-complement 64-bit integers (`[-2^63, 2^63 - 1]`) or hex strings to unsigned 64-bit EAs (`[0, 2^64 - 1]`); Constants: `UINT64_MASK`, `INT64_SIGN_BIT`, `UINT64_MOD`
  - `to_sqlite_int64(value: int)` -> int -- converts unsigned 64-bit EAs (`>= 2^63`) to signed SQLite `int64` bind parameters
  - `DECOMPILATION_FAILURE_EXACT`, `DECOMPILATION_FAILURE_PREFIX`, `DECOMPILATION_FAILURE_SQL_FILTER`, `DECOMPILATION_FAILURE_SQL_MATCH`
  - `is_decompilation_failure(code: str | None)` -> bool / `has_real_decompiled(code: str | None)` -> bool -- authoritative check rejecting `None`, empty/whitespace strings, and all 6 Hex-Rays failure sentinel forms
  - `is_json_sentinel_dict(obj: Any)` -> bool -- detects `json_safety` truncation/metadata dicts (`_truncated`, `_serialization_metadata`, `_error`)
  - `is_analysis_warning(entry: Any)` -> bool / `partition_analysis_diagnostics(raw_or_list: Any)` -> `tuple[list[dict], list[dict]]` -- separates `(errors, warnings)` so benign `{"stage": "hexrays_warning", ...}` diagnostics are not counted as hard errors
  - `parse_vtable_context_classes(vtable_contexts: Any)` -> list[str] -- two-tier class extractor prioritizing `rtti_vtable["class_name"]` and enforcing ISO C++ (`[class.virtual]`, `[temp.mem]/3`) + MSVC ABI vtable slot grammar on `reconstructed_classes`
  - `is_vtable_slot_function(func: FunctionRecord, *, guard_target_eas: Collection[int] = ())` -> bool -- structural C++ virtual-slot predicate using PE LoadConfig guard target EAs, IDA `function_flags` (`IDA_FUNC_LIB = 0x04`, `IDA_FUNC_THUNK = 0x80`), IDA demangled signatures, and MSVC C++ ABI access/template encodings
- **FunctionRecord**(dataclass)
  - Fields: `function_id`, `function_name`, `mangled_name`, `function_signature`, `function_signature_extended`, `decompiled_code`, `assembly_code`, `inbound_xrefs`, `outbound_xrefs`, `simple_inbound_xrefs`, `simple_outbound_xrefs`, `vtable_contexts`, `global_var_accesses`, `dangerous_api_calls`, `string_literals`, `stack_frame`, `loop_analysis`, `analysis_errors`, plus v3/v4 `function_address` (unsigned EA), `function_end_address` (unsigned EA), `function_size`, `function_flags`
  - `start_address`: unsigned 64-bit EA from v3/v4 `function_address`, v1 `function_id`, or `None` when the v3/v4 address column exists as `NULL`
- **FileInfoRecord**(dataclass)
  - Fields: `file_name`, `md5_hash`, `sha256_hash`, `security_features`, `exports`, `entry_point`, `tls_callbacks`, `load_config`, plus v4 `pe_image_base` (unsigned EA), `ida_image_base` (unsigned EA), `pe_header_blob`, `data_directories`, `tls_directory` (`parsed_data_directories` / `parsed_tls_directory` cached properties; `None` on v1–v3 DBs)
- **parse_json_safe**(data: str | dict | None) -> dict | list | None
  - Parses JSON strings from DB columns into Python objects.
- `strip_ea_prefix(line)` / `strip_ea_prefix_multiline(asm)` -- remove v3/v4 `0x<EA>` assembly prefixes (`helpers.assembly_prefix`)
- `function_record_to_extract_dict(func)` / `EXTRACT_ROW_KEYS` -- canonical 18-key extract payload stripping legacy `has_canary` while preserving v2 `has_gs_cookie` + `canary_evidence` (`helpers.extract_payload`)
- `lookup_db_function_id(db, name)` -- unique DB id or `None`
- `apply_db_function_ids(entries, workspace_root=)` / `resolve_function_batch(..., workspace_root=)`
- Name-resolve CLIs take `--workspace-root` (`find_module_db.py`, `index_functions.py`, `lookup_function.py`, `resolve_function_file.py`, `query_function.py`, `validate_command_args.py`, `unified_search.py --all`)

### analyzed_files_db
Manages the tracking database (`analyzed_files.db`) for all analyzed modules (13-column v0.9.16 schema).

- **AnalyzedFilesDB**(db_path: str)
  - `get_all()` -> list[AnalyzedFileRecord]
  - `get_by_file_name(name: str)` -> list[AnalyzedFileRecord]
  - `get_by_file_path(file_path: str)` -> AnalyzedFileRecord | None
  - `get_by_status(status: str)` -> list[AnalyzedFileRecord]
  - `get_complete()` / `get_pending()` / `get_analyzing()` / `get_failed()` -> list[AnalyzedFileRecord]
  - `get_by_hash(*, md5: str | None = None, sha256: str | None = None)` -> list[AnalyzedFileRecord]
  - `get_by_filters(*, status=None, extension=None, name_contains=None, run_id=None, failed_attempts=None)` -> list[AnalyzedFileRecord] (column-presence guarded for older tracking DBs)
  - `get_analysis_db_path(file_path: str)` -> Path | None
  - `get_cross_module_xrefs(function_name: str)` -> CrossModuleXrefResult
- **AnalyzedFileRecord**(dataclass)
  - Fields: `file_path`, `base_dir`, `file_name`, `file_extension`, `md5_hash`, `sha256_hash`, `analysis_db_path`, `status` (`PENDING` | `ANALYZING` | `COMPLETE` | `FAILED`), `analysis_flags`, `analysis_start_timestamp`, `analysis_completion_timestamp`, `run_id`, `failed_attempts`, plus `parsed_analysis_flags`

### db_paths
Centralized resolution for database file paths.

- `resolve_db_path(db_path: str, workspace_root: Path)` -> str
  - Resolves a DB path relative to *workspace_root*, falling back to `extracted_dbs/`.
- `resolve_db_path_auto(db_path: str)` -> str
  - Same as above but auto-detects workspace root from helpers/ location.
- `resolve_module_db(module_name_or_path: str, workspace_root: Path, *, require_complete: bool = True)` -> str | None
  - Resolves a module name or `.db` path to an absolute DB path.
- `resolve_module_db_auto(module_name_or_path: str, *, require_complete: bool = True)` -> str | None
  - Same as above but auto-detects workspace root.
- `resolve_tracking_db(workspace_root: Path)` -> str | None
  - Returns the path to `analyzed_files.db` (checks `extracted_dbs/` then root).
- `resolve_tracking_db_auto()` -> str | None
  - Same as above but auto-detects workspace root.
- `workspace_root_from_analysis_db(db_path: str | Path)` -> Path | None
  - Infers `<workspace>` when *db_path* lives in `extracted_dbs/`.
    Returns `None` for unrelated paths so callers can fall back to auto-detect.

## 2. Function Resolution

### function_index
High-performance function-to-file resolution using `function_index.json` (including v0.9.16 `address`, `asm_files`, and `is_flirt_lib` / `"FLIRT_LIB"`).

- `LIBRARY_TAGS`: tuple of library tags (`"WIL"`, `"STL"`, `"WRL"`, `"CRT"`, `"ETW/TraceLogging"`, `"FLIRT_LIB"`).
- `load_function_index(module_name: str, *, workspace_root: Path | None = None)` -> dict | None
  - Loads the function index for a specific module.
- `load_function_index_for_db(db_path: str | Path)` -> dict | None
  - Loads the sibling `extracted_code/<stem>/function_index.json` when
    *db_path* is under `extracted_dbs/`. Works for a detached extraction.
- `lookup_function(function_name: str, module_name: str | None = None, *, workspace_root: Path | None = None)` -> list[dict]
  - Resolves a function name across one or all modules, enriching `function_id` from the authoritative analysis DB.
- `is_flirt_lib(entry: dict)` -> bool -- `True` when `entry.get("is_flirt_lib")` is set.
- `get_library_tag(entry: dict)` -> str | None -- returns `entry["library"]`, or `"FLIRT_LIB"` when `is_flirt_lib(entry)` is `True`.
- `is_library_function(entry: dict)` -> bool / `is_application_function(entry: dict)` -> bool -- unified library vs application predicates honoring both `library` and `is_flirt_lib`.
- `get_address(entry: dict)` -> str | None -- returns v3/v4 hex start EA string (`"0x..."`) when present.
- `get_files(entry: dict)` / `get_primary_file(entry: dict)` -- `.cpp` file list / primary `.cpp` filename.
- `get_asm_files(entry: dict)` / `get_primary_asm_file(entry: dict)` -- `.asm` file list / primary `.asm` filename (handles both v0.9.16 `asm_files` and legacy `asm_file`).
- `resolve_function_file(function_name: str, module_name: str | None = None, *, workspace_root: Path | None = None)` -> Path | None
- `resolve_asm_file(function_name: str, module_name: str | None = None, *, workspace_root: Path | None = None)` -> Path | None
- `filter_by_library(index: dict, *, library: str | None = None, app_only: bool = False, lib_only: bool = False)` -> dict
- `filter_application_functions(function_index: dict)` -> dict
- `compute_stats(index: dict)` -> dict (`total_functions`, `app_functions`, `library_functions`, `flirt_lib_count`, `library_breakdown`, `file_count`, `files`, `decompiled_count`, `assembly_count`, `no_decompiled_count`)

### function_resolver
Unified function lookup across multiple modules.

- `resolve_function(db: IndividualAnalysisDB, identifier: str | int)` -> FunctionRecord | None
  - Resolves a function by its name or integer ID.
- `search_functions_by_pattern(db: IndividualAnalysisDB, pattern: str)` -> list[FunctionRecord]
  - Searches functions using substring or regex patterns.

### unified_search
Multi-dimensional search across module databases.

- **unified_search.py** (Standalone Script)
  - Dimensions: `name`, `signature`, `string`, `api`, `dangerous`, `class`, `export`
  - Match Modes: `substring`, `regex`, `fuzzy`
  - Usage: `python .claude/helpers/unified_search.py <db> --query <term>`

## 3. Analysis Taxonomies

### api_taxonomy
Classification of Win32/NT APIs into functional and security categories.

- `classify_api(api_name: str)` -> str | None
  - Returns the functional category (e.g., `file_io`, `registry`, `network`).
- `classify_api_security(api_name: str)` -> str | None
  - Returns the security impact category (e.g., `privilege_escalation`, `data_leakage`).
- `classify_api_fingerprint(api_name: str)` -> str | None
  - Returns a coarse fingerprint bucket (`"com"`, `"rpc"`, `"security"`, `"crypto"`) for module-level density counting.
- `get_dangerous_api_set()` -> set[str]
  - Returns a set of all APIs classified as security-sensitive.
- `DISPATCH_KEYWORDS`: tuple of function-name substrings suggesting dispatch/routing behaviour.
- `strip_import_prefix(api_name: str)` -> str
  - Removes IDA import-thunk prefixes (`__imp_`, `_imp_`, `j_`, `cs:`) from an API name.
- `IMP_PREFIX_RE` -- Compiled regex for import-prefix stripping.

### type_constants
Mappings for C/C++ type sizes and IDA-to-C type conversions.

- `TYPE_SIZES`: dict[str, int] (e.g., `BYTE: 1`, `DWORD: 4`)
- `IDA_TO_C_TYPE`: dict[str, str] (e.g., `_BYTE: unsigned char`)
- `SIZE_TO_C_TYPE`: dict[int, str] (e.g., `4: uint32_t`)

## 4. Graph & Topology

### callgraph
Directed graph construction and traversal for function xrefs.

- **CallGraph**
  - `from_functions(functions: list[FunctionRecord])` -> CallGraph
  - `reachable_from(func_id: int, max_depth: int = 5)` -> set[int]
  - `callers_of(func_id: int, max_depth: int = 5)` -> set[int]
  - `find_path(start_id: int, end_id: int)` -> list[int] | None
  - `get_stats()` -> dict (node count, edge count, SCC count)

### cross_module_graph
Resolution of external function calls across analyzed modules.

- **CrossModuleGraph**(tracking_db: AnalyzedFilesDB)
  - `resolve_external_call(caller_module: str, callee_name: str)` -> FunctionWithModuleInfo | None
  - `build_cross_module_chain(start_func: str, start_module: str, depth: int = 3)` -> list

## 5. Infrastructure

### cache
Filesystem-based result caching with DB mtime validation.

- `get_cached(db_path: str, operation: str, params: dict = None)` -> dict | None
  - Retrieves a cached result if the DB mtime matches and TTL is valid.
- `cache_result(db_path: str, operation: str, data: dict, params: dict = None)` -> None
  - Atomically writes a result to the cache directory.
- `clear_cache(module_name: str = None)` -> None
  - Clears the cache for a specific module or the entire runtime.

### script_runner
Subprocess management and dynamic module loading.

- `run_skill_script(skill: str, script: str, args: list[str])` -> dict
  - Executes a skill script as a subprocess and returns the parsed JSON output.
- `load_skill_module(skill: str, script: str)` -> module
  - Dynamically imports a skill script as a Python module.
- `find_skill_script(skill: str, script: str)` -> Path
  - Resolves the absolute path to a skill script.

### json_output
Standardized JSON output for skill scripts.

- `emit_json(data: dict, *, status: str = "ok")` -> None
  - Writes a dict to stdout wrapped with a `"status"` key.
- `emit_json_list(key: str, items: list, *, extra: dict = None)` -> None
  - Writes a list payload under *key*, wrapped with `"status"`.
- `should_force_json(args)` -> bool
  - Returns `True` when `--json` was passed or `--workspace-dir` is set.

### errors
Structured JSON error reporting to stderr.

- `emit_error(message: str, code: str)` -> None
  - Writes `{"error": message, "code": code}` to stderr and exits with code 1.
- `log_error(message: str, code: str)` -> None
  - Writes the error JSON to stderr without exiting.
- `log_warning(message: str)` -> None
  - Writes a warning message to stderr.

### progress
Throttled progress reporting for long-running operations.

- **ProgressReporter**(total: int, operation: str)
  - `update(current: int)` -> None
  - `status_message(msg: str)` -> None
- `progress_iter(iterable, total: int = None, operation: str = "")` -> iterator
  - Wraps an iterable with automatic progress reporting.

## 6. Utilities

### mangled_names
Parsing of Microsoft C++ mangled names.

- `parse_class_from_mangled(mangled_name: str)` -> dict | None
  - Extracts `class_name`, `method_name`, `namespaces`, and `role` (e.g., `constructor`).

### module_profile
Access to pre-computed module fingerprints.

- `load_module_profile(module_dir: Path)` -> dict | None
- `load_profile_for_db(db_path: Path)` -> dict | None
  - Resolves `module_profile.json` from an analysis DB path. Prefers the sibling `extracted_code/<stem>/module_profile.json` and falls back to identity-verified `Path(db_path).parent / "module_profile.json"` when `--generate-cpp` was disabled.
- `get_noise_ratio(profile: dict)` -> float
- `get_flirt_lib_count(profile: dict)` -> int (v0.9.16 `library_profile.flirt_lib_count`, default `0`)
- `get_flirt_lib_ratio(profile: dict)` -> float (v0.9.16 `library_profile.flirt_lib_ratio`, default `0.0`)
- `get_gs_cookie_coverage(profile: dict)` -> float | None (v0.9.16 `security_posture.gs_cookie_coverage_pct`)
- `get_technology_flags(profile: dict)` -> dict[str, bool] (e.g., `com`, `rpc`, `winrt`, `named_pipes`)

### batch_operations
Efficient loading of multiple function records.

- `batch_extract_function_data(db: IndividualAnalysisDB, func_ids: list[int])` -> list[dict]
- `batch_resolve_functions(db: IndividualAnalysisDB, identifiers: list[str | int])` -> list[FunctionRecord]

## 7. WinRT Index

### winrt_index
WinRT server index built from extraction data across four access contexts (caller IL x server privilege).

- **WinrtAccessContext**(enum) -- `HIGH_IL_ALL`, `HIGH_IL_PRIVILEGED`, `MEDIUM_IL_ALL`, `MEDIUM_IL_PRIVILEGED`
- **WinrtMethod**(dataclass) -- `access`, `type`, `name`, `file`; properties: `short_name`, `class_name`, `binary_name`
- **WinrtInterface**(dataclass) -- `name`, `guid`, `methods: list[WinrtMethod]`, `pseudo_idl: list[str]`; property: `method_count`
- **WinrtServer**(dataclass) -- server class metadata with computed properties:
  - `is_out_of_process`, `is_in_process`, `runs_as_system`, `has_permissive_sddl`, `is_remote_activatable`, `is_base_trust`
  - `risk_tier(context)` -> str -- compute risk tier for a given access context
  - `best_risk_tier` -> str -- highest risk across all contexts
  - `to_dict()` -> dict
- **WinrtIndex** -- queryable index:
  - `load(data_root)` -- load all four access contexts
  - `get_servers_for_module(name)` -> list[WinrtServer]
  - `get_servers_by_class(class_name)` -> WinrtServer | None
  - `get_procedures_for_module(name)` -> list[str]
  - `is_winrt_procedure(module, func_name)` -> bool
  - `get_interfaces_for_module(name)` -> list[WinrtInterface]
  - `get_methods_for_class(class_name)` -> list[WinrtMethod]
  - `search_methods(pattern)` -> list[WinrtMethod]
  - `get_access_contexts_for_class(class_name)` -> set[WinrtAccessContext]
  - `get_privileged_surface(caller_il)` -> list[WinrtServer]
  - `get_servers_by_risk(tier)` -> list[WinrtServer]
  - `summary()` -> dict
- **get_winrt_index**(force_reload: bool = False) -> WinrtIndex -- cached singleton
- **invalidate_winrt_index**() -- clear cached index

### com_index
COM server index built from extraction data across four access contexts (caller IL x server privilege).

- **ComAccessContext**(enum) -- `HIGH_IL_ALL`, `HIGH_IL_PRIVILEGED`, `MEDIUM_IL_ALL`, `MEDIUM_IL_PRIVILEGED`
- **ComMethod**(dataclass) -- `access`, `type`, `name`, `file`, `interface_name`; properties: `short_name`, `class_name`, `binary_name`
- **ComInterface**(dataclass) -- `name`, `guid`, `methods: list[ComMethod]`, `pseudo_idl: list[str]`; property: `method_count`
- **ComServer**(dataclass) -- CLSID metadata with computed properties:
  - `is_out_of_process` (includes DLL surrogate), `is_in_process`, `runs_as_system`, `has_permissive_launch`, `has_permissive_access`
  - `is_remote_activatable`, `is_trusted_marshaller`, `can_elevate`, `auto_elevation`
  - `risk_tier(context)` -> str -- compute risk tier for a given access context
  - `best_risk_tier` -> str -- highest risk across all contexts
  - `to_dict()` -> dict
- **ComIndex** -- queryable index:
  - `load(data_root)` -- load all four access contexts
  - `get_servers_for_module(name)` -> list[ComServer]
  - `get_server_by_clsid(clsid)` -> ComServer | None
  - `get_procedures_for_module(name)` -> list[str]
  - `is_com_procedure(module, func_name)` -> bool
  - `get_interfaces_for_module(name)` -> list[ComInterface]
  - `get_methods_for_clsid(clsid)` -> list[ComMethod]
  - `search_methods(pattern)` -> list[ComMethod]
  - `get_access_contexts_for_clsid(clsid)` -> set[ComAccessContext]
  - `get_privileged_surface(caller_il)` -> list[ComServer]
  - `get_servers_by_risk(tier)` -> list[ComServer]
  - `get_elevatable_servers()` -> list[ComServer]
  - `get_servers_by_service(name)` -> list[ComServer]
  - `find_servers_for_interface(iid)` -> list[ComServer]
  - `summary()` -> dict
- **get_com_index**(force_reload: bool = False) -> ComIndex -- cached singleton
- **invalidate_com_index**() -- clear cached index

## 8. Validation & Sessions

### validation
Integrity checking for analysis databases.

- `validate_analysis_db(db_path: str)` -> ValidationResult
- `quick_validate(db_path: str)` -> bool

### session_utils
Session ID, detached hook workspace/agent resolution, and scratchpad path management.

- `resolve_session_id(stdin_data: dict)` -> str
  - Resolves the current session ID from environment variables or the hook
    protocol's stdin JSON payload. Resolution priority:
    1. `AGENT_SESSION_ID` env var
    2. `conversation_id` from stdin (Cursor)
    3. `session_id` from stdin (Claude Code)
    4. UUID4 fallback
- `resolve_hook_workspace_and_agent(stdin_data: dict, default_agent_dir: Path)` -> tuple[Path, Path]
  - Resolves `(workspace_root, agent_dir)` for lifecycle hooks across `.claude/` overlay workspaces, source checkouts, and standalone detached extraction directories (`stdin_data["cwd"]` / `workspace_roots`).
- `scratchpad_path(session_id: str, agent_dir: Path | None = None)` -> Path
  - Returns the path to the session-scoped scratchpad file (`<agent_dir>/hooks/scratchpads/{session_id}.md`).

### cleanup_workspace
Retention-based cleanup of stale workspace runs, triage state files, expired caches, and old findings.

- `cleanup_workspace(older_than_days: int, dry_run: bool = False, workspace_root: Path | None = None, agent_dir: Path | None = None)` -> dict[str, int]
  - Safely scopes cleanup (`runs_deleted`, `states_deleted`, `evict_stale(cache_root=...)`, `purge_old_findings(..., db_path=...)`) to `eff_agent_dir` without ever falling back to `_RUNTIME_ROOT` when an explicit detached `workspace_root` lacks `.claude/`.

## 9. Decompiled Code Parsing

### decompiled_parser
Regex-based extraction of function calls, arguments, and parameter usage from IDA decompiled C/C++ code.

- `extract_function_calls(code: str, *, keywords: frozenset[str] = _DEFAULT_KEYWORDS)` -> list[dict]
  - Extracts call sites from decompiled code. Handles multi-line calls by joining lines when parentheses are unbalanced. Each dict has: `function_name`, `line_number`, `line`, `arguments`, `result_var`.
- `discover_calls_with_xrefs(code: str, xrefs: list[dict], *, keywords: frozenset[str] = _DEFAULT_KEYWORDS)` -> list[dict]
  - Uses DB `simple_outbound_xrefs` as ground truth for call discovery, enriches with argument expressions from the regex parser. Preferred over `extract_function_calls` alone.
- `split_arguments(args_str: str)` -> list[str]
  - Splits comma-delimited argument strings while respecting nested `()` and `[]`.
- `find_param_in_calls(code: str, param_name: str, *, keywords: frozenset[str] = _DEFAULT_KEYWORDS)` -> list[dict]
  - Finds calls where a named parameter appears in an argument expression. Each dict has: `function_name`, `arg_position`, `arg_expression`, `line_number`, `is_direct`.
- `extract_balanced_parens(text: str, start: int = 0)` -> str | None
  - Extracts content from balanced parentheses starting at `text[start]`.

### struct_scanner
Scans x64 assembly code for struct/class field accesses to infer memory layouts. Assembly is the sole evidence source -- it provides deterministic sizes from instruction operands.

- `scan_assembly_struct_accesses(asm: str)` -> list[dict]
  - Scans x64 assembly for `[reg+offset]` memory access patterns with ptr-size inference. Returns dicts with: `base`, `byte_offset`, `size`, `param_num`, `source`, `line_num`.
- `scan_batch_struct_accesses(code: str, type_sizes: dict[str, int])` -> list[dict]
  - Batch-lift style scanning: returns `base`, `offset`, `size`, `type_name`, `pattern` for indexed, direct, and zero-offset accesses.
- `merge_struct_fields(fields: list[dict])` -> list[dict]
  - Merges overlapping field accesses from multiple functions into a unified layout sorted by offset.
- `parse_signature_params(signature: str)` -> dict[str, str]
  - Parses C-style function signature parameter names and types into a `{name: type}` dict.

## 10. Taint & Data Flow Analysis

## 11. Finding Normalization & Merging

### finding_schema
Unified finding schema for normalizing results across all vulnerability scanners (taint, memory corruption, logic).

- **Finding**(dataclass) -- Scanner-agnostic vulnerability finding.
  - Fields: `function_name`, `function_id`, `module`, `source_type`, `source_category`, `sink`, `sink_category`, `severity`, `score`, `exploitability_score`, `exploitability_rating`, `verification_status`, `guards`, `path`, `evidence_lines`, `summary`, `extra`
  - `to_dict()` -> dict
  - `dedup_key` (property) -> str -- Deduplication key: `function_id::sink::source_category`.
  - `path_signature` (property) -> str -- SHA-256 hash prefix of sorted path elements.
- `from_taint_finding(finding: dict, func_info: dict | None = None)` -> Finding
  - Converts a taint-analysis finding dict to a unified Finding.
- `from_memory_finding(finding: dict)` -> Finding
  - Converts a MemCorruptionFinding dict to a unified Finding.
- `from_logic_finding(finding: dict)` -> Finding
  - Converts a LogicFinding dict to a unified Finding.
- `from_verified_finding(verified: dict)` -> Finding
  - Converts a VerificationResult dict to a unified Finding (handles both memory and logic verified outputs).
- `normalize_scanner_output(data: dict, source_type: str)` -> list[Finding]
  - Extracts findings from a scanner's JSON output and normalizes them. Handles both raw and verified finding lists.

### finding_merge
Merges, deduplicates, and ranks findings across multiple scanner outputs.

- `merge_findings(*scanner_outputs: tuple[dict, str])` -> list[Finding]
  - Merges findings from multiple scanners. Each arg is `(data_dict, source_type)`. Returns deduplicated, score-sorted list.
- `deduplicate(findings: list[Finding], *, max_per_key: int = 3)` -> list[Finding]
  - Removes duplicate findings (same function + sink + category). Keeps up to `max_per_key` distinct paths per dedup key, sorted by score.
- `rank(findings: list[Finding])` -> list[Finding]
  - Sorts findings by composite score descending. Uses exploitability_score if available, severity as tiebreaker.
- `findings_summary(findings: list[Finding])` -> dict
  - Produces summary: total count, by_severity, by_source, top_score.

### report_comparison
Cross-report finding comparison for AI vulnerability scanners.

- `discover_reports(reports_dir: Path, scan_type: str | None = None)` -> list[ReportMeta]
  - Finds `.findings.json` companion files in a reports directory, sorted by timestamp (newest first).
- `load_findings_json(path: Path)` -> dict
  - Loads and validates a `.findings.json` companion file. Raises FileNotFoundError or ValueError.
- `compare_findings(current: dict, previous: dict)` -> ComparisonResult
  - Compares findings between two scan reports. Matches by vulnerability_type + primary_function. Returns recurring, new, missed, severity changes, verdict conflicts, remediation changes, coverage delta.
- `format_comparison_section(result: ComparisonResult, previous_report_path: str | None, previous_timestamp: str | None)` -> str
  - Generates a markdown `## Previous Findings Comparison` section for appending to scan reports.

## 12. Assembly Analysis

### calling_conventions
x64 fastcall register mappings and assembly width constants.

- `PARAM_REGISTERS`: dict[int, set[str]] -- Parameter number (1-based) to register alias set (e.g., `1: {"rcx", "ecx", "cx", "cl", "ch"}`).
- `REGISTER_TO_PARAM`: dict[str, int] -- Reverse lookup: register name to parameter number.
- `PARAM_REGS_X64` -- Backward-compatible alias for `REGISTER_TO_PARAM`.
- `ASM_REG_SIZES`: dict[str, int] -- Register name to byte width (e.g., `"rax": 8`, `"eax": 4`).
- `ASM_PTR_SIZES`: dict[str, int] -- Instruction operand width qualifiers (e.g., `"byte": 1`, `"qword": 8`).
- `STACK_REGS`: frozenset[str] -- Stack/frame registers excluded from struct-field inference.
- `param_name_for(param_number: int)` -> str
  - Returns IDA-style positional parameter name (`a1`, `a2`, ...).

## 13. Security Analysis Helpers

### param_risk

Parameter surface metadata from C-style signatures.

- `describe_parameter_surface(signature)` → `dict` with keys: `param_count`, `has_buffer_pointer`, `has_string_pointer`, `has_size_param`, `has_buffer_size_pair`, `has_handle`, `has_com_interface`, `has_struct_pointer`, `has_flags_param`, `pointer_param_count`, `characteristics`
- `PARAM_TYPE_PATTERNS` -- 11 regex patterns mapping Windows types to categories
- `BUFFER_SIZE_PAIR_PATTERNS` -- 3 compiled regexes detecting buffer+size parameter pairs

### sddl_parser
SDDL ACE parsing with Deny support and effective permission computation.

- **ParsedACE**(dataclass)
  - Fields: `ace_type` (`"A"` Allow or `"D"` Deny), `flags`, `rights`, `object_guid`, `inherit_object_guid`, `account_sid`
- `parse_sddl_aces(sddl: str)` -> list[ParsedACE]
  - Parses all ACEs from an SDDL string in evaluation order.
- `effective_permissions_for_sid(sddl: str, sid: str, *, permissive_sids: set[str] | None = None)` -> tuple[bool, str]
  - Determines whether a SID has effective access after Deny evaluation. Returns `(has_access, reason)`.
- `is_permissive_sddl(sddl: str)` -> bool
  - Checks whether any permissive SID (WD, AC, AU, IU) has effective access. Correctly handles Deny overrides.
- `PERMISSIVE_SIDS`: frozenset of well-known permissive SID abbreviations.

## 14. Command & Pipeline Infrastructure

### command_validation
Pre-execution validation for slash command arguments.

- **CommandValidationResult**(dataclass)
  - Fields: `ok`, `errors`, `error_codes`, `warnings`, `resolved`
  - `add_error(msg: str, code: ErrorCode | str)` -> None
  - `add_warning(msg: str)` -> None
  - `json_safe_resolved()` -> dict — `resolved` with `FunctionRecord` values replaced by `to_identity_dict()` (no code bodies). CLI `--json` uses this.
- `validate_module(module_name: str, workspace_root: Path | None = None, *, allow_code_only: bool = False)` -> CommandValidationResult
  - Validates module existence and DB accessibility. On success, `result.resolved["db_path"]` contains the absolute DB path.
- `validate_function_arg(db_path: str, function_ref: str)` -> CommandValidationResult
  - Validates that a function reference resolves in the given DB. On success, `result.resolved["function"]` is the `FunctionRecord` (library) plus `function_id` / `function_name`.
- `validate_depth_param(value: Any, max_depth: int = 20)` -> CommandValidationResult
  - Validates a depth parameter is a positive integer within bounds.
- `validate_command_args(command_name: str, args: dict[str, Any], workspace_root: Path | None = None)` -> CommandValidationResult
  - Dispatches to per-command validators based on `command_name`. Validates module, function, depth, and command-specific flags.
- `command_preflight(command_name: str, module: str | None = None, function: str | None = None, **kwargs)` -> CommandValidationResult
  - Convenience wrapper: validates and resolves all arguments in one call.

### pipeline_schema
Schema parsing and validation for headless batch pipeline YAML definitions.

- **StepConfig**(dataclass, frozen) -- Metadata for a supported pipeline step.
  - Fields: `name`, `kind` (StepKind), `description`, `goal`, `valid_options`
- **StepDef**(dataclass, frozen) -- A parsed step entry from the YAML file.
  - Fields: `name`, `options`, `config`
- **PipelineSettings**(dataclass, frozen) -- Execution settings after config/YAML merge.
  - Fields: `continue_on_error`, `max_workers`, `step_timeout`, `parallel_modules`, `max_module_workers`, `no_cache`
  - `module_workers` (property) -> int
- **PipelineDef**(dataclass, frozen) -- Fully parsed pipeline definition.
  - Fields: `name`, `source_path`, `modules`, `steps`, `settings`, `output`
- **ResolvedModule**(dataclass, frozen) -- Module name resolved to a concrete DB path.
  - Fields: `module_name`, `db_path`
- `STEP_REGISTRY`: dict[str, StepConfig] -- Registry of all supported pipeline step names.
- `load_pipeline(yaml_path: str | Path)` -> PipelineDef
  - Parses a YAML pipeline definition file into a typed `PipelineDef`.
- `resolve_modules(modules: list[str] | Literal["all"], workspace_root: Path)` -> list[ResolvedModule]
  - Resolves module names (or `"all"`) to concrete DB paths.
- `validate_pipeline(definition: PipelineDef, workspace_root: Path)` -> ValidationResult
  - Validates a parsed pipeline: checks steps exist in registry, modules resolve, options are valid.
- `render_output_path(template: str, module_name: str, workspace_root: Path)` -> str
  - Renders an output directory path from a template with `{module}`, `{timestamp}` placeholders.

### pipeline_executor
Execution engine for headless batch pipelines.

- **StepResult**(dataclass) -- Outcome of one pipeline step.
  - Fields: `step_name`, `status`, `elapsed_seconds`, `workspace_path`, `error`, `data`
- **ModuleResult**(dataclass) -- Execution summary for a single module.
  - Fields: `module_name`, `db_path`, `status`, `elapsed_seconds`, `step_results`, `errors`
- **BatchResult**(dataclass) -- Execution summary for a full batch run.
  - Fields: `pipeline_name`, `source_path`, `output_dir`, `status`, `dry_run`, `settings`, `modules`, `total_elapsed_seconds`
- `execute_module(module: ResolvedModule, steps: list[StepDef], settings: PipelineSettings, batch_dir: str | Path)` -> ModuleResult
  - Executes all pipeline steps for a single module.
- `execute_pipeline(definition: PipelineDef, workspace_root: Path)` -> BatchResult
  - Executes a full batch pipeline: resolves modules, dispatches steps (with optional module-level parallelism), writes manifest and summary.
- `dispatch_goal_step(step: StepDef, module: ResolvedModule, settings: PipelineSettings, batch_dir: Path)` -> StepResult
  - Dispatches a goal-type step (triage, security) to the triage-coordinator agent.
- `dispatch_scan_step(step: StepDef, module: ResolvedModule, settings: PipelineSettings, batch_dir: Path)` -> StepResult
  - Dispatches a security-scan step (memory, logic scanners).
- `dispatch_skill_step(step: StepDef, module: ResolvedModule, settings: PipelineSettings, batch_dir: Path)` -> StepResult
  - Dispatches a skill-group step (classify, callgraph, taint, dossiers, entrypoints).
- `write_batch_manifest(batch_dir: str | Path, definition: PipelineDef, progress: dict)` -> None
  - Writes/updates the batch manifest file with current progress.
- `write_batch_summary(batch_dir: str | Path, batch_result: BatchResult)` -> str
  - Writes the final batch summary JSON and returns its path.

## 15. Workspace & Orchestration

### workspace
Run-directory I/O primitives for multi-step workflow handoff.

- `create_run_dir(module_name: str, goal: str)` -> str
  - Creates and returns a new workspace run directory path under `.claude/workspace/`.
- `list_runs(module: str | None = None, goal: str | None = None, limit: int | None = 10)` -> list[dict]
  - Lists workspace runs, optionally filtered by module or goal. Returns manifest metadata per run.
- `write_results(run_dir: str | Path, step_name: str, full_data: Any, summary_data: Any)` -> dict[str, str]
  - Writes full `results.json` and `summary.json` for a step. Returns paths dict.
- `read_results(run_dir: str | Path, step_name: str)` -> Any
  - Reads and returns full results JSON for a step (with workspace envelope).
- `read_step_payload(run_dir: str | Path, step_name: str)` -> Any
  - Reads and returns the unwrapped skill output payload (envelope stripped).
- `read_summary(run_dir: str | Path, step_name: str)` -> Any
  - Reads and returns summary JSON for a step.
- `get_step_paths(run_dir: str | Path, step_name: str)` -> dict[str, str]
  - Returns paths for a step's results and summary files (no I/O).
- `update_manifest(run_dir: str | Path, step_name: str, status: str, summary_path: str | Path)` -> None
  - Updates the manifest with step status and summary path reference.
- `summarize_json_payload(payload: Any)` -> dict
  - Produces a compact preview of a JSON payload (key counts, list lengths, scalar truncation).
- `utc_iso()` -> str -- Returns current UTC time as ISO-8601 string.
- `safe_name(value: str, fallback: str = "item")` -> str -- Sanitizes a string for use in file paths.
- `coerce_path(value: str | Path)` -> Path -- Resolves a path to absolute.
- `MANIFEST_FILE`, `RESULTS_FILE`, `SUMMARY_FILE` -- Filename constants.

### workspace_bootstrap
Workspace step setup bootstrap reducing boilerplate for skill scripts.

- `prepare_step(run_dir: str | Path, step_name: str)` -> dict[str, str]
  - Creates step subdirectory and returns paths for output files (`step_name`, `step_path`, `results_path`, `summary_path`).
- `complete_step(run_dir: str | Path, step_name: str, full_data: Any, summary_data: Any, status: str = "success")` -> dict[str, str]
  - Writes step results + summary and updates the manifest in one call.

### workspace_validation
Validates workspace handoff compliance for run directories.

- **WorkspaceValidationResult**(dataclass)
  - Fields: `valid`, `run_dir`, `issues`, `manifest`, `step_count`
  - `to_dict()` -> dict
- `validate_workspace_run(run_dir: str | Path)` -> WorkspaceValidationResult
  - Validates: run directory exists, manifest.json is valid, steps have status and summary_path, referenced files exist, each step directory has results.json and summary.json.

### agent_common
Shared orchestration helpers for agent scripts.

- **AgentStep**(dataclass, frozen) -- Description of a skill-script invocation.
  - Fields: `name`, `skill_name`, `script_name`, `args`, `timeout`, `json_output`, `workspace_dir`, `workspace_step`, `max_retries`
- **AgentStepResult**(dataclass) -- Execution result for one step.
  - Fields: `name`, `skill_name`, `script_name`, `success`, `elapsed_seconds`, `exit_code`, `error`, `stdout`, `stderr`, `json_data`
  - `to_dict()` -> dict
- **AgentBase** -- Shared runner wrapper for agent skill invocations.
  - `run_skill_script_result(skill_name, script_name, args, *, timeout, json_output, workspace_dir, workspace_step, max_retries, warn_on_failure)` -> dict
  - `run_skill_script(skill_name, script_name, args, *, timeout, workspace_dir, workspace_step, max_retries)` -> dict | list | None
- **AgentOrchestrator** -- Lightweight step execution with retry and circuit-breaker.
  - `__init__(runner: AgentBase | None, *, max_workers: int = 4, failure_threshold: int | None = None)`
  - `run_step(step: AgentStep)` -> AgentStepResult
  - `results` (property) -> list[AgentStepResult]
  - `summary()` -> dict -- Aggregate statistics: total, failed, elapsed, steps.

## 16. Cross-Module Indexes

### import_export_index
PE import/export table index across all analyzed modules for loader-level dependency resolution (`_CACHE_VERSION = 3`).

- **ExportEntry**(dataclass, frozen)
  - Fields: `module`, `db_path`, `name`, `ordinal`, `is_forwarded`, `forwarded_to`
- **ImportEntry**(dataclass, frozen)
  - Fields: `importing_module`, `source_module`, `function_name`, `is_delay_loaded`, `ordinal`, `iat_ea` (`int | None`, populated from Schema v3/v4 `imports.iat_ea` or `file_info.json` `address`, including Schema v4 `.didat` delay-load slots)
- **ImportExportIndex** -- Queryable index (context manager).
  - `__init__(tracking_db: str | None = None, workspace_root: str | Path | None = None, *, max_workers: int = 8, no_cache: bool = False)`
  - `who_exports(function_name: str)` -> list[ExportEntry] -- Modules whose PE export table contains the function.
  - `who_imports(function_name: str, *, source_module: str | None = None)` -> list[ImportEntry] -- Modules that import the function (preserves all distinct `iat_ea` IAT/`.didat` slots).
  - `module_consumers(module_name: str)` -> dict[str, list[str]] -- Modules that import from *module_name*, grouped by importing module (function names deduplicated across dual IAT/`.didat` slots).
  - `module_suppliers(module_name: str)` -> dict[str, list[str]] -- Modules that *module_name* imports from, grouped by supplier (function names deduplicated across dual IAT/`.didat` slots).
  - `resolve_forwarder_chain(module: str, function_name: str)` -> list[ExportEntry] -- Follows PE forwarded export chains to the final implementation.
  - `dependency_graph()` -> dict[str, set[str]] -- Module-to-module dependency edges from PE import tables.
  - `module_export_list(module_name: str)` -> list[ExportEntry] -- All exports for a module.
  - `summary()` -> dict -- Aggregate statistics (module count, export count, import count).
  - Context manager: `with ImportExportIndex() as idx: ...`

### type_constants (expanded)
IDA type size mappings and C type translation tables. Expands the brief entry in section 3.

- `TYPE_SIZES`: dict[str, int] -- IDA type name to byte size (e.g., `"_BYTE": 1`, `"DWORD": 4`, `"_QWORD": 8`). Covers `_BYTE`, `BYTE`, `char`, `_WORD`, `WORD`, `short`, `_DWORD`, `DWORD`, `int`, `LONG`, `HRESULT`, `_QWORD`, `QWORD`, `__int64`, and unsigned variants.
- `IDA_TO_C_TYPE`: dict[str, str] -- IDA type name to C standard type for header generation (e.g., `"_DWORD": "uint32_t"`, `"HRESULT": "HRESULT"`).
- `SIZE_TO_C_TYPE`: dict[int, str] -- Field byte-size to default C type (e.g., `1: "uint8_t"`, `4: "uint32_t"`, `8: "uint64_t"`).

## 17. Low-Level Utilities

### sql_utils
Shared SQL utilities for safe LIKE queries.

- `escape_like(value: str)` -> str
  - Escapes SQL LIKE meta-characters (`\`, `%`, `_`) so the value is matched literally. Callers must append `ESCAPE '\'` to the LIKE clause.
- `LIKE_ESCAPE`: str -- The SQL `ESCAPE '\'` clause fragment to append to LIKE expressions.

### logging_config
Centralized logging configuration for the runtime.

- `configure_logging()` -> None
  - Sets up the `helpers` logger hierarchy with a stderr handler. Safe to call multiple times. Level controlled by `DEEPEXTRACT_LOG_LEVEL` environment variable (default `WARNING`).

## 18. Oh My Pi (`omp`) Integration

### deepextract_omp
Launcher and workspace discovery linker for running `omp` (`oh-my-pi`) against DeepExtract extraction workspaces on Windows, Linux, and macOS (invoked via `bin/deepextract-omp` or `bin/deepextract-omp.cmd`).

- `DEFAULT_SECRET_KEYS`: `("OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY", "FIREWORKS_API_KEY")`
- `discovery_link_plan(project: Path, agent_dir: Path)` -> list[tuple[Path, Path, str]]
  - Plans `<project>/.omp/{rules,agents,commands,skills}` links (when `<project>/.claude/<kind>` is absent) plus `<project>/.omp/extensions/claude-hooks-bridge.ts` and writes `<project>/.omp/.deepextract_runtime.json` (`version`, `agent_dir`, `project_root`, `python`, `managed_links`), using NTFS junctions / copies cleanly on unprivileged Windows.
- `build_launch_plan(argv: list[str], *, cwd: Path | None = None, environ: Mapping[str, str] | None = None)` -> LaunchPlan
- `apply_plan(plan: LaunchPlan)` -> int
- `validate_models_document(data: Any, *, where: str)` -> None -- fail-closed schema validation for `config/omp/models.yml`.

### omp_rpc_client
Headless JSON-RPC v2 client (`omp --mode rpc`) and 13-tool DeepExtract host-tool dispatcher.

- **OmpRpcClient** -- bidirectional JSONL RPC client supporting `prompt`, `prompt_and_wait`, `steer`, `follow_up`, `abort`, `get_state`, `set_model`, `set_thinking_level`, `new_session`, `get_session_stats`, `set_subagent_subscription`, `reply_host_tool_result`, and `close`.
- **HostToolDispatcher**(runtime_dir: Path, *, workspace_root: Path | None = None, max_workers: int = 4)
  - Registers and executes the 13 `deepextract_*` custom host tools (`modules`, `triage`, `search`, `function`, `xrefs`, `call_edges`, `dossier`, `entrypoints`, `exports`, `types`, `com`, `rpc`, `winrt`) in background threads.
- `resolve_module_db(runtime_dir: Path, module: str, workspace_root: Path | None = None)` -> str
- `build_tool_argv(tool_name: str, args: Mapping[str, Any], *, runtime_dir: Path, db_resolver=None, workspace_root: Path | None = None)` -> list[str]
- `build_tool_argv_list(tool_name: str, args: Mapping[str, Any], *, runtime_dir: Path, db_resolver=None, workspace_root: Path | None = None)` -> list[list[str]] (`call_edges`: inbound `callers` -> `build_call_graph.py --callers=<fn> --max-depth <depth> --json`; outbound `callees` -> `analyze_detailed_xrefs.py --function <fn> --depth <depth> --json`)
- `run_host_tool(tool_name: str, args: Mapping[str, Any], *, runtime_dir: Path, db_resolver=None, runner=None, workspace_root: Path | None = None)` -> dict

### omp_claude_hooks_bridge & omp_grind_live_proof_pad
Bridges `omp` extension lifecycle events (`omp/extensions/claude-hooks-bridge.ts`) to `hooks.json` (`sessionStart`, `stop`, `sessionEnd`).

- `resolve_runtime_layout(start: Path)` -> RuntimeLayout -- resolves `workspace` and `agent_dir` via `<cur>/.omp/.deepextract_runtime.json` first, then `.claude/` or source-checkout layout.
- `run_bridge_event(omp_event: str, *, workspace: Path, session_id: str, ...)` -> BridgeResult
- `omp_grind_live_proof_pad.py` -- deterministic CLI helper creating/inspecting session scratchpads via `scratchpad_path(session_id, agent_dir=layout.agent_dir)`.
