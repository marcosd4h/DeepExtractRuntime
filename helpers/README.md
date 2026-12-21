# Helpers Library

Shared Python modules for querying DeepExtractIDA analysis outputs. Every
skill script, agent script, hook, and command in the runtime imports from
this library. It is the single source of truth for database access, function
resolution, classification, error handling, and all other cross-cutting
infrastructure.

> **Rule: never reimplement what helpers already provide.** Before writing any
> utility code in a new script, check this reference. Using helpers ensures
> consistency, prevents divergent implementations, and lets every script
> benefit when a helper is improved.

---

## When to Use Helpers

Use the helpers library whenever you are developing:

- **Skill scripts** (`skills/<name>/scripts/*.py`) -- import via `_common.py`
- **Agent scripts** (`agents/<name>/scripts/*.py`) -- import via `_common.py`
- **Hook scripts** (`hooks/*.py`) -- import after adding `.claude` to `sys.path`
- **Inline Python** in command workflows -- run from `.claude/` working directory
- **Tests** (`tests/*.py`) -- import directly since `conftest.py` handles paths

If your code touches an analysis database, resolves a function, classifies an
API, emits JSON output, reports an error, or does anything listed in the
categories below -- there is a helper for it.

---

## Import Patterns

### From skill/agent scripts (recommended)

Route through your `scripts/_common.py` which handles workspace bootstrap:

```python
# scripts/_common.py
from skills._shared import bootstrap, make_db_resolvers

WORKSPACE_ROOT = bootstrap(__file__)
resolve_db_path, resolve_tracking_db = make_db_resolvers(WORKSPACE_ROOT)

from helpers import (  # noqa: E402
    open_individual_analysis_db,
    emit_error,
    resolve_function,
)
```

Then in your script:

```python
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))

from _common import resolve_db_path, open_individual_analysis_db, emit_error
from helpers.callgraph import CallGraph          # additional helpers not in _common
from helpers.errors import db_error_handler      # submodule imports
```

### From hook scripts

Hooks add `.claude` to `sys.path` manually:

```python
AGENT_DIR = Path(__file__).resolve().parent.parent  # .claude/
sys.path.insert(0, str(AGENT_DIR))

from helpers.analyzed_files_db import open_analyzed_files_db
from helpers.session_utils import resolve_session_id
```

### From inline Python in commands

Run from the `.claude/` directory so `helpers` is importable:

```bash
cd <workspace>/.claude && python -c "
from helpers.validation import validate_workspace_data
status = validate_workspace_data('..')
print(status)
"
```

### Import style

Two styles are supported. Both work; use whichever is clearest:

```python
# Style A: top-level re-exports (concise, most common)
from helpers import open_individual_analysis_db, resolve_function, emit_error

# Style B: submodule imports (explicit provenance)
from helpers.errors import emit_error, db_error_handler
from helpers.json_output import emit_json
from helpers.callgraph import CallGraph
```

Style A uses the 170+ symbols re-exported by `helpers/__init__.py`. Style B
is preferred when you need symbols not in the top-level re-exports, or when
you want the import to show which module a symbol comes from.

---

## Helper Categories

### Database Access

Open and query the read-only SQLite databases produced by DeepExtractIDA.
All connections enforce `PRAGMA query_only = ON`.

| Operation | Helper | Module |
|-----------|--------|--------|
| Open per-module analysis DB | `open_individual_analysis_db(db_path)` | `individual_analysis_db` |
| Read PE imports (v3/v4 table / JSON fallback) | `db.get_imports()` | `individual_analysis_db` |
| Read globals (v3/v4 table) | `db.get_globals()` | `individual_analysis_db` |
| Read compressed segments / bytes (v4) | `db.get_segments()`, `db.get_segment_at_ea(ea)`, `db.read_segment_bytes(ea, size)` | `individual_analysis_db` |
| Lookup function by unsigned 64-bit EA | `db.get_function_by_address(ea)`, `db.get_function_containing_ea(ea)` | `individual_analysis_db` |
| Query relational xrefs | `db.get_function_xrefs(...)` | `individual_analysis_db` |
| Signed SQLite <-> unsigned 64-bit EA | `to_unsigned_ea(val)`, `to_sqlite_int64(ea)` | `individual_analysis_db` |
| Check real Hex-Rays pseudocode | `has_real_decompiled(code)`, `is_decompilation_failure(code)` | `individual_analysis_db` |
| Partition errors vs `hexrays_warning` | `partition_analysis_diagnostics(raw)` | `individual_analysis_db` |
| Extract MSVC RTTI / C++ vtable classes | `parse_vtable_context_classes(vtable_contexts)` | `individual_analysis_db` |
| Open tracking DB (13-col module index) | `open_analyzed_files_db(db_path)` (`get_complete()`, `get_failed()`) | `analyzed_files_db` |
| Resolve DB path from module name | `resolve_db_path_auto(db_path)` | `db_paths` |
| Resolve tracking DB path | `resolve_tracking_db_auto(workspace)` | `db_paths` |
| Infer workspace from analysis DB | `workspace_root_from_analysis_db(db_path)` | `db_paths` |
| Windows long-path support | `safe_long_path(path)` | `db_paths` |
| Escape SQL LIKE meta-characters | `escape_like(value)` / `LIKE_ESCAPE` | `sql_utils` |

**Key types:** `IndividualAnalysisDB`, `FunctionRecord`, `FileInfoRecord`,
`AnalyzedFilesDB`, `AnalyzedFileRecord`.

### Function Resolution

Look up, search, filter, and batch-resolve functions.

| Operation | Helper | Module |
|-----------|--------|--------|
| Resolve by name or ID | `resolve_function(db, name_or_id)` | `function_resolver` |
| Search by regex pattern | `search_functions_by_pattern(db, pattern)` | `function_resolver` |
| External symbol alias lookup | `load_module_symbol_aliases()`, `resolve_alias_to_vas()`, `get_aliases_for_va()` | `symbol_aliases` |
| Normalize module stem | `normalize_module_stem(name)` | `module_name` |
| Load function index from JSON | `load_function_index_for_db(db_path)` | `function_index` |
| Lookup in index | `lookup_function(index, name)` | `function_index` |
| Batch resolve multiple functions | `batch_resolve_functions(db, ids)` | `batch_operations` |
| Batch extract function data | `batch_extract_function_data(db, ids)` | `batch_operations` |
| Canonical extract row | `function_record_to_extract_dict(func)` / `EXTRACT_ROW_KEYS` | `extract_payload` |
| DB-authoritative function id | `lookup_db_function_id(db, name)` | `function_resolver` |
| Command preflight CLI | `python helpers/validate_command_args.py <cmd> --module <name> [--workspace-root PATH] --json` | `validate_command_args` |
| Filter application-only functions | `filter_application_functions(index)` | `function_index` |
| Check library / FLIRT boilerplate (`FLIRT_LIB`) | `is_library_function(entry)`, `is_flirt_lib(entry)`, `get_library_tag(entry)` | `function_index` |
| Resolve `.cpp` / `.asm` files | `resolve_function_file(...)`, `resolve_asm_file(...)`, `get_asm_files(entry)` | `function_index` |

### API Classification

Classify Win32/NT APIs by category and security relevance.

| Operation | Helper | Module |
|-----------|--------|--------|
| Classify API by functional area | `classify_api(api_name)` | `api_taxonomy` |
| Classify API for security impact | `classify_api_security(api_name)` | `api_taxonomy` |
| Get API fingerprint for a set | `classify_api_fingerprint(api_list)` | `api_taxonomy` |
| Get dangerous API set | `get_dangerous_api_set()` | `api_taxonomy` |
| Full API taxonomy (17 categories) | `API_TAXONOMY` | `api_taxonomy` |
| Security API categories (11 cats) | `SECURITY_API_CATEGORIES` | `api_taxonomy` |

### Call Graph and Cross-Module Analysis

Build, traverse, and query directed call graphs.

| Operation | Helper | Module |
|-----------|--------|--------|
| Build call graph | `CallGraph.from_functions(functions)` | `callgraph` |
| Reachable from a node | `graph.reachable_from(func_id)` | `callgraph` |
| Find path between functions | `graph.bfs_path(src, dst)` | `callgraph` |
| Strongly connected components | `graph.strongly_connected_components()` | `callgraph` |
| Cross-module graph | `CrossModuleGraph(...)` | `cross_module_graph` |
| Module resolver for xrefs | `ModuleResolver(...)` | `cross_module_graph` |
| Classify callgraph node (app/lib/thunk) | `classify_callgraph_node(name, entry)` | `callgraph_classify` |

### Module Profiles

Query pre-computed module fingerprints (noise ratio, API surface, complexity).

| Operation | Helper | Module |
|-----------|--------|--------|
| Load profile for a DB | `load_profile_for_db(db_path)` | `module_profile` |
| Load all module profiles | `load_all_profiles(workspace)` | `module_profile` |
| Get noise ratio (library %) | `get_noise_ratio(profile)` | `module_profile` |
| Get FLIRT library count / ratio | `get_flirt_lib_count(profile)`, `get_flirt_lib_ratio(profile)` | `module_profile` |
| Get structural `/GS` cookie coverage | `get_gs_cookie_coverage(profile)` | `module_profile` |
| Get technology flags | `get_technology_flags(profile)` | `module_profile` |

### param_risk

Parameter surface metadata from C-style signatures.

- `describe_parameter_surface(signature)` → `dict` with keys: `param_count`, `has_buffer_pointer`, `has_string_pointer`, `has_size_param`, `has_buffer_size_pair`, `has_handle`, `has_com_interface`, `has_struct_pointer`, `has_flags_param`, `pointer_param_count`, `characteristics`
- `PARAM_TYPE_PATTERNS` -- 11 regex patterns mapping Windows types to categories
- `BUFFER_SIZE_PAIR_PATTERNS` -- 3 compiled regexes detecting buffer+size parameter pairs

### winrt_index

WinRT server index built from extraction data across four access contexts.

- **WinrtIndex** -- queryable index over WinRT server registrations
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
  - `get_all_classes()` -> list[str]
  - `get_all_modules()` -> list[str]
  - `summary()` -> dict
- **WinrtServer**(dataclass) -- server class metadata with risk tier computation
- **WinrtInterface**(dataclass) -- interface with GUID, methods, pseudo-IDL
- **WinrtMethod**(dataclass) -- method with name, access type, binary file
- **WinrtAccessContext**(enum) -- HIGH_IL_ALL, HIGH_IL_PRIVILEGED, MEDIUM_IL_ALL, MEDIUM_IL_PRIVILEGED
- **get_winrt_index**() -> WinrtIndex -- cached singleton
- **invalidate_winrt_index**() -- clear cached index

### com_index

COM server index built from extraction data across four access contexts.

- **ComIndex** -- queryable index over COM server registrations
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
  - `get_all_clsids()` -> list[str]
  - `get_all_modules()` -> list[str]
  - `get_all_services()` -> list[str]
  - `summary()` -> dict
- **ComServer**(dataclass) -- CLSID metadata with risk tier computation, elevation/DCOM/marshalling flags
- **ComInterface**(dataclass) -- interface with GUID, methods, pseudo-IDL
- **ComMethod**(dataclass) -- method with name, access type, binary file, interface name
- **ComAccessContext**(enum) -- HIGH_IL_ALL, HIGH_IL_PRIVILEGED, MEDIUM_IL_ALL, MEDIUM_IL_PRIVILEGED
- **get_com_index**() -> ComIndex -- cached singleton
- **invalidate_com_index**() -- clear cached index

### rpc_index

RPC server index loader and query engine. Loads ground-truth RPC interface data
from `config/assets/rpc_data/rpc_servers.json`.

| Symbol | Type | Description |
|--------|------|-------------|
| `RpcIndex` | class | Queryable index of RPC interfaces and procedures |
| `RpcInterface` | dataclass | Single RPC interface with UUID, procedures, endpoints |
| `get_rpc_index()` | function | Return global singleton `RpcIndex` (lazy-loaded) |
| `invalidate_rpc_index()` | function | Clear cached singleton (for testing) |

Key query methods on `RpcIndex`:
- `get_procedures_for_module(name)` -- confirmed RPC procedure names for a binary
- `is_rpc_procedure(module, func)` -- exact match against known procedures
- `get_interface_for_procedure(module, func)` -- returns the owning `RpcInterface`
- `get_interfaces_for_module(module)` -- all interfaces registered in a binary
- `get_all_modules()` -- all module names that host RPC interfaces
- `compute_blast_radius(uuid)` -- co-hosted sibling interfaces in same process

### ipc_workspace

Cross-references workspace modules (from `extracted_code/`) against the COM,
RPC, and WinRT indexes to discover which workspace modules implement IPC
servers. Handles folder-name-to-filename normalization via `file_info.json`.

| Symbol | Type | Description |
|--------|------|-------------|
| `discover_workspace_ipc_servers(ipc_types)` | function | Intersect workspace modules with IPC indexes; returns per-type results with access contexts and summary counts |

### IPC Security Audit and Dispatch Discovery

Shared infrastructure for COM, RPC, WinRT, and dispatch-table security audits.

| Operation | Helper | Module |
|-----------|--------|--------|
| Shared IPC audit graph, preload & worklist | `discover_ipc_entry_points()`, `build_group_callgraph()`, `preload_code()`, `match_vulnerability_patterns()`, `deduplicate_must_analyze_worklist()` | `ipc_audit_common` |
| Method auth-level & indirect dangerous call analysis | `analyze_method_security_deep()`, `analyze_method_security_shallow()`, `infer_auth_level()`, `detect_indirect_dangerous_calls()` | `security_patterns` |
| Structural dispatch table & slot discovery | `discover_dispatch_tables()`, `resolve_dispatch_slots()`, `find_dispatch_sites()`, `emit_handlers_for_tables()` | `dispatch_table_discovery` |

### Assembly & Field Lifecycle Verification

Deterministic assembly-level verification helpers for AI scanners and manual audits.

| Operation | Helper | Module |
|-----------|--------|--------|
| Verify cited assembly instructions exist verbatim | `instruction_in_assembly()`, `instruction_fragments()`, `normalize_hex_variants()` | `assembly_citation` |
| Function-scoped struct field lifecycle trace | `trace_field_lifecycle()` (`python .claude/helpers/data_flow_tracer.py`) | `data_flow_tracer` |
| Module-wide struct field lifecycle trace | `trace_field_lifecycle()` (`python .claude/helpers/field_lifecycle_tracer.py`) | `field_lifecycle_tracer` |

### Error Handling and Output

Structured error reporting, JSON output, and progress feedback. All scripts
must use these rather than raw `print()` or `sys.exit()`.

| Operation | Helper | Module |
|-----------|--------|--------|
| Fatal error (exit 1) | `emit_error(msg, code)` | `errors` |
| Raise in library code | `raise ScriptError(msg, code)` | `errors` |
| Non-fatal warning | `log_warning(msg, code)` | `errors` |
| DB error context manager | `db_error_handler(db_path, op)` | `errors` |
| Emit JSON to stdout | `emit_json(data)` | `json_output` |
| Emit JSON list wrapper | `emit_json_list(key, items)` | `json_output` |
| Check if JSON mode forced | `should_force_json()` | `json_output` |
| Progress status to stderr | `status_message(msg)` | `progress` |
| Progress iterator | `progress_iter(items, label)` | `progress` |
| Class-based progress | `ProgressReporter(total, label)` | `progress` |

**Error codes:** `NOT_FOUND`, `INVALID_ARGS`, `DB_ERROR`, `PARSE_ERROR`,
`NO_DATA`, `AMBIGUOUS`, `UNKNOWN`.

### Logging Configuration

Side-effect-only module that configures the `helpers` Python logger hierarchy
on import. All helper modules use `logging.getLogger(__name__)` to inherit this
configuration. The structured JSON error protocol (`emit_error`, `log_warning`)
remains the primary agent-facing output; Python logging is for human debugging
(cache tracing, DB query timing, module resolution diagnostics).

| Operation | Helper | Module |
|-----------|--------|--------|
| Configure logger hierarchy (auto-runs on import) | `configure_logging()` | `logging_config` |

Controlled by the `DEEPEXTRACT_LOG_LEVEL` environment variable (default
`WARNING`). Set to `DEBUG` for full tracing.

### Caching

Filesystem cache with 24-hour TTL validated by database modification time.

| Operation | Helper | Module |
|-----------|--------|--------|
| Check cache | `get_cached(db_path, key, params)` | `cache` |
| Store in cache | `cache_result(db_path, key, data, params)` | `cache` |
| Clear module cache | `clear_cache(module, operation)` | `cache` |
| Clear cache by DB path | `clear_cache_for_db(db_path, operation)` | `cache` |

### Validation

Pre-flight checks and argument validation.

| Operation | Helper | Module |
|-----------|--------|--------|
| Validate workspace data exists | `validate_workspace_data(workspace)` | `validation` |
| Validate analysis DB integrity | `validate_analysis_db(db_path)` | `validation` |
| Quick-validate a DB | `quick_validate(db_path)` | `validation` |
| Validate function ID format | `validate_function_id(func_id)` | `validation` |
| Validate positive integer | `validate_positive_int(value)` | `validation` |

### Parsing and Type Utilities

Helpers for parsing decompiled code, assembly, mangled names, and types.

| Operation | Helper | Module |
|-----------|--------|--------|
| Parse class from mangled name | `parse_class_from_mangled(name)` | `mangled_names` |
| Extract function calls from source | `extract_function_calls(source)` | `decompiled_parser` |
| Split function arguments | `split_arguments(arg_string)` | `decompiled_parser` |
| Strip v3 `0x<EA>` assembly prefixes | `strip_ea_prefix(line)` | `assembly_prefix` |
| Scan struct accesses (assembly) | `scan_assembly_struct_accesses(asm)` | `struct_scanner` |
| Batch struct scanning | `scan_batch_struct_accesses(funcs)` | `struct_scanner` |
| Merge scanned struct fields | `merge_scanned_struct_fields(fields)` | `struct_scanner` |
| x64 calling convention tables | `PARAM_REGISTERS`, `REGISTER_TO_PARAM` | `calling_conventions` |
| IDA type to C type mapping | `IDA_TO_C_TYPE`, `TYPE_SIZES` | `type_constants` |
| Strip IDA import prefixes | `strip_import_prefix(api_name)` | `api_taxonomy` |

### Script Runner (Inter-Skill Calls)

Execute skill and agent scripts as subprocesses.

| Operation | Helper | Module |
|-----------|--------|--------|
| Find a skill script path | `find_skill_script(skill, script)` | `script_runner` |
| Run a skill script | `run_skill_script(skill, script, args)` | `script_runner` |
| Load a skill module in-process | `load_skill_module(skill, module)` | `script_runner` |
| Get workspace root path | `get_workspace_root()` | `script_runner` |
| Get workspace args | `get_workspace_args()` | `script_runner` |

### Pipeline Planning and Execution

Parse YAML batch pipeline definitions, resolve modules, and execute headless
multi-module analysis runs.

| Operation | Helper | Module |
|-----------|--------|--------|
| Load pipeline YAML | `load_pipeline(yaml_path)` | `pipeline_schema` |
| Validate pipeline definition | `validate_pipeline(definition, root)` | `pipeline_schema` |
| Resolve module list | `resolve_modules(modules, root)` | `pipeline_schema` |
| Render output directory | `render_output_path(template, name, root)` | `pipeline_schema` |
| Step registry | `STEP_REGISTRY` | `pipeline_schema` |
| Execute one module | `execute_module(module, steps, settings, batch_dir)` | `pipeline_executor` |
| Execute batch pipeline | `execute_pipeline(definition, root)` | `pipeline_executor` |
| Write batch manifest | `write_batch_manifest(batch_dir, definition, progress)` | `pipeline_executor` |
| Write batch summary | `write_batch_summary(batch_dir, result)` | `pipeline_executor` |

### Findings Store

SQLite-backed cross-session finding accumulation. Stores confirmed findings from scan runs with score-monotone upsert semantics. See `docs/persistence-and-lifecycle.md` for full documentation.

| Operation | Helper | Module |
|-----------|--------|--------|
| Insert or update finding (score monotone) | `upsert_finding(finding, run_id)` | `findings_store` |
| Load findings with filters | `load_findings(module, min_score, severity, source_type, limit)` | `findings_store` |
| Load findings for a specific run | `load_findings_for_run(run_id)` | `findings_store` |
| Update verification status | `update_verification(dedup_key, status, score)` | `findings_store` |
| Update exploitability fields | `update_exploitability(dedup_key, score, rating)` | `findings_store` |
| Delete findings older than N days | `purge_old_findings(older_than_days)` | `findings_store` |
| Aggregate counts by severity/source | `get_summary(module)` | `findings_store` |
| Bound store with fixed db_path | `FindingsStore(db_path)` | `findings_store` |

### report_comparison

| Operation | Helper | Module |
|-----------|--------|--------|
| Discover report companions in module dir | `discover_reports(reports_dir, scan_type)` | `report_comparison` |
| Load and validate .findings.json | `load_findings_json(path)` | `report_comparison` |
| Compare findings across two reports | `compare_findings(current, previous)` | `report_comparison` |
| Generate comparison markdown section | `format_comparison_section(result, prev_path)` | `report_comparison` |

### Workspace and Orchestration

Multi-step workflow handoff and agent orchestration.

| Operation | Helper | Module |
|-----------|--------|--------|
| List workspace runs | `list_runs(module=None, goal=None, limit=10)` | `workspace` |
| Prepare workspace step | `prepare_step(run_dir, step)` | `workspace_bootstrap` |
| Complete workspace step | `complete_step(run_dir, step, data)` | `workspace_bootstrap` |
| Validate workspace run | `validate_workspace_run(run_dir)` | `workspace_validation` |
| Resolve session ID | `resolve_session_id(stdin_data)` | `session_utils` |
| Resolve hook `(workspace_root, agent_dir)` | `resolve_hook_workspace_and_agent(stdin_data, default_agent_dir)` | `session_utils` |
| Get scratchpad path | `scratchpad_path(session_id, agent_dir=None)` | `session_utils` |
| Manage grind-loop scratchpad lifecycle | `create_scratchpad()`, `update_scratchpad()`, `close_scratchpad()`, `registered_scratchpad_path()` | `scratchpad` |
| Chunked base64 staging & atomic write | `load_b64_parts()`, `finalize_parts()`, `abort_staging()`, `exec_and_write_json()` | `write_large_file` |
| Read-only workflow artifact index | `catalog_workflow_artifacts()`, `search_workflow_artifacts()`, `show_workflow_artifact()` | `workflow_artifacts` |
| Agent base class | `AgentBase` | `agent_common` |
| Agent orchestrator | `AgentOrchestrator` | `agent_common` |
| Hierarchical config loader | `load_config()` | `config` |

### Oh My Pi (`omp`) Integration

Launchers, lifecycle hook bridges, and JSON-RPC v2 host-tool dispatchers for [oh-my-pi](https://github.com/can1357/oh-my-pi) (`omp`). See [`../docs/omp.md`](../docs/omp.md) and [`../docs/omp_host_tools.md`](../docs/omp_host_tools.md).

| Operation | Helper | Module |
|-----------|--------|--------|
| Build & apply `.omp/` launch plan + NTFS junctions | `build_launch_plan()`, `apply_plan()`, `discovery_link_plan()` | `deepextract_omp` |
| JSON-RPC v2 client & 13-tool host dispatcher | `OmpRpcClient`, `HostToolDispatcher`, `run_host_tool(..., workspace_root=)` | `omp_rpc_client` |
| Bridge `omp` extension events to `hooks.json` | `resolve_runtime_layout()`, `run_bridge_event()` | `omp_claude_hooks_bridge` |
| Deterministic grind scratchpad proof CLI | `python .claude/helpers/omp_grind_live_proof_pad.py --session-id <id>` | `omp_grind_live_proof_pad` |

### Standalone Scripts

Run directly from the command line (not imported as modules):

| Script | Purpose | Usage |
|--------|---------|-------|
| `unified_search.py` | Search across functions, strings, APIs, classes, exports | `python .claude/helpers/unified_search.py <db> --query <term> [--json]` |
| `cleanup_workspace.py` | Clean old workspace run directories | `python .claude/helpers/cleanup_workspace.py [--older-than DAYS] [--dry-run]` |
| `pipeline_cli.py` | Headless batch pipeline CLI (run, validate, list-steps) | `python .claude/helpers/pipeline_cli.py run <yaml> [--json]` |
| `qa_runner.py` | Parse QA test plan, execute testable commands, report results | `python .claude/helpers/qa_runner.py [--prefix PREFIX] [--test ID] [--list] [--json]` |
| `health_check.py` | Validate workspace data, DBs, registries, and config | `python .claude/helpers/health_check.py [--quick|--full] [--json]` |
| `select_audit_callees.py` | Select callees for deep extraction during /audit (Steps 3h+3i) | `python .claude/helpers/select_audit_callees.py <db> --dossier <path> [--attack-surface <path>] [--json]` |
| `select_backward_traces.py` | Select backward trace targets for /audit Step 3c | `python .claude/helpers/select_backward_traces.py --dossier <path> [--extract-callee <path>] [--json]` |
| `json_extract.py` | Extract specific keys or search within large JSON files (auto-unwraps workspace envelopes) | `python .claude/helpers/json_extract.py <file> <key> [--grep <pattern>] [--keys] [--raw]` |
| `ipc_index_inspect.py` | Diagnose IPC index state: COM/RPC/WinRT server counts, module attribution, edge counts, generic-host check | `python .claude/helpers/ipc_index_inspect.py --summary \| --com \| --rpc \| --winrt [--module <name>] \| --edges \| --check-hosts [--json]` |
| `data_flow_tracer.py` | Function-scoped struct field lifecycle tracer over assembly operands and DB xrefs | `python .claude/helpers/data_flow_tracer.py <db> --function <name> --field-offset 0x108 [--json]` |
| `field_lifecycle_tracer.py` | Module-wide struct field lifecycle tracer (writes, reads, NULL-assignments across all functions) | `python .claude/helpers/field_lifecycle_tracer.py <db> --field-offset 0x600 [--json]` |
| `write_large_file.py` | Stage chunked base64 parts and atomically finalize large workspace outputs | `python .claude/helpers/write_large_file.py finalize --staging-dir <dir> --out <path> [--json]` |
| `workflow_artifacts.py` | Catalog, search, and show durable scanner reports, finding ledgers, and workspace runs | `python .claude/helpers/workflow_artifacts.py catalog \| search \| show [--json]` |

> **Programmatic search**: Skill scripts that need to combine search with other
> logic should import `run_search` directly instead of spawning a subprocess:
>
> ```python
> from helpers.unified_search import run_search
> results = run_search(db_path, "CreateProcess", dimensions=["name", "api"])
> for hit in results.matches:
>     print(hit.function_name, hit.relevance_score)
> ```
>
> This avoids subprocess overhead and gives direct access to `UnifiedSearchResults`
> with per-hit relevance scoring.  The CLI entrypoint remains available for
> agent-level use via command workflows.

---

## Common Anti-Patterns

These are the most frequent mistakes when developing scripts. All are avoided
by using the appropriate helper.

| Anti-Pattern | Use Instead |
|-------------|-------------|
| Raw `sqlite3.connect()` | `open_individual_analysis_db(db_path)` |
| `SELECT * FROM functions WHERE ...` | `resolve_function(db, name_or_id)` |
| Manual path joining for DBs | `resolve_db_path_auto(workspace, module)` |
| `print(json.dumps(...))` for output | `emit_json(data)` |
| `sys.exit(1)` with print to stderr | `emit_error(msg, code)` |
| Hand-parsing function/class names | `parse_class_from_mangled(name)` |
| Custom API categorization | `classify_api(name)` or `classify_api_security(name)` |
| `print("Processing...")` to stdout | `status_message("Processing...")` (writes to stderr) |
| Manual cache file management | `get_cached()` / `cache_result()` |

---

## Developing a New Helper

If you need shared logic that does not fit any existing module, consider adding
a new helper. Follow these steps:

1. Create `helpers/<module_name>.py` with a module docstring.
2. Keep the module focused on one functional area.
3. Add public symbols to `helpers/__init__.py` re-exports and `__all__`.
4. Update this README with the new module in the appropriate category table.
5. Add tests in `.claude/tests/` covering the public API.
6. Use `ScriptError` for recoverable errors; let callers decide how to handle.
7. Never write to databases -- all helpers are read-only.

---

## Subpackage Documentation

Detailed documentation for the database subpackages:

- [`analyzed_files_db/README.md`](analyzed_files_db/README.md) -- tracking database API
- [`individual_analysis_db/README.md`](individual_analysis_db/README.md) -- per-binary analysis database API
- [`function_index/`](function_index/) -- JSON index for fast function-to-file resolution

## Further Reading

| Document | Description |
|----------|-------------|
| [Helper API Reference](../docs/helper_api_reference.md) | Full public API for all helper modules |
| [Skill Authoring Guide](../docs/skill_authoring_guide.md) | Section 7: Helper Integration Reference |
| [Command Authoring Guide](../docs/command_authoring_guide.md) | Section 4: Python Execution Context |
| [Agent Authoring Guide](../docs/agent_authoring_guide.md) | Section 4: Shared Utilities |
| [Error Handling Convention](../rules/error-handling-convention.md) | Layered error handling rules (`.cursor/rules/error-handling-convention.mdc` twin) |
| [JSON Output Convention](../rules/json-output-convention.md) | stdout/stderr separation rules (`.cursor/rules/json-output-convention.mdc` twin) |
