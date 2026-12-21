"""Helpers for querying DeepExtract analysis outputs.

Modules:
    analyzed_files_db   -- Tracking DB (module index, status, hashes)
    individual_analysis_db -- Per-binary analysis DB (functions, file_info)
    function_index      -- JSON index for fast function-to-file resolution
    api_taxonomy        -- Win32/NT API prefix classification
    module_profile      -- Pre-computed module fingerprints (library, API, complexity)
    db_paths            -- Centralized DB path resolution (resolve_db_path, resolve_tracking_db)
    session_utils       -- Session ID resolution and scratchpad path utilities
    batch_operations    -- Bulk function loading by ID/name list
    cross_module_graph  -- Cross-module call graph resolution and traversal
    progress            -- Progress indicators for long-running operations
    validation          -- DB schema validation and integrity checking
    config              -- Hierarchical configuration with env-var overrides
    logging_config      -- Centralized logging configuration for debug/trace output
    module_discovery    -- Canonical module/DB directory scanning (iter_module_dirs, iter_module_dbs)
    workspace           -- Workspace run-directory I/O primitives (create_run_dir, list_runs, write_results, ...)
    workspace_bootstrap -- Convenience wrappers for workspace step setup (prepare_step, complete_step)
    sql_utils           -- SQL LIKE escaping (escape_like, LIKE_ESCAPE), used by
                           individual_analysis_db and analyzed_files_db
    ipc_audit_common    -- Shared IPC security audit helpers (COM/RPC/WinRT/dispatch)
    security_patterns   -- Security pattern analysis (auth checks, dangerous indirect calls)
    dispatch_table_discovery -- Structural dispatch table & slot discovery
    callgraph_classify  -- Callgraph node classification (app vs library/CRT/thunk)
    symbol_aliases      -- External symbol alias loading and VA resolution
    module_name         -- Canonical module stem normalization
    scratchpad          -- Session-correlated grind-loop scratchpad lifecycle
    assembly_citation   -- Assembly instruction citation verification helpers
    data_flow_tracer    -- Function-scoped struct field lifecycle tracer (CLI + library)
    field_lifecycle_tracer -- Module-wide struct field lifecycle tracer (CLI + library)
    write_large_file    -- Chunked base64 staging and atomic write helper (CLI + library)
    workflow_artifacts  -- Read-only workflow artifact catalog/search/show (CLI + library)

Standalone scripts:
    unified_search.py   -- Multi-dimension search across a module DB.
                           Run directly:  python .claude/helpers/unified_search.py <db> --query <term>
                           Searches: function names, signatures, strings, APIs, classes, exports.
    cleanup_workspace.py -- Cleanup old workspace run directories and stale state files.
                           Run directly:  python .claude/helpers/cleanup_workspace.py [--older-than DAYS] [--dry-run]
    pipeline_cli.py     -- Headless batch pipeline CLI (run, validate, list-steps).
                           Run directly:  python .claude/helpers/pipeline_cli.py run <yaml> [--json]
    qa_runner.py        -- QA test runner for automated quality checks.
                           Run directly:  python .claude/helpers/qa_runner.py [options]
    health_check.py     -- Workspace health check (extraction data, DBs, registries, config).
                           Run directly:  python .claude/helpers/health_check.py [--quick|--full] [--json]
    select_audit_callees.py -- Select callees for deep extraction during /audit (Steps 3h + 3i).
                           Run directly:  python .claude/helpers/select_audit_callees.py <db_path> --dossier <path> [--json]
    select_backward_traces.py -- Select backward trace targets for /audit Step 3c.
                           Run directly:  python .claude/helpers/select_backward_traces.py --dossier <path> [--json]
    ipc_index_inspect.py    -- IPC index diagnostics (COM/RPC/WinRT server counts, module attribution, edge counts).
                           Run directly:  python .claude/helpers/ipc_index_inspect.py --summary [--json]
    deepextract_omp.py      -- Portable oh-my-pi (omp) launcher, discovery linker, and runtime manifest builder.
                           Run directly:  python .claude/helpers/deepextract_omp.py --project <dir> -- [omp args]
    omp_claude_hooks_bridge.py -- Structural Claude/Cursor hooks.json bridge for oh-my-pi (omp) extensions.
                           Run directly:  python .claude/helpers/omp_claude_hooks_bridge.py run --event <evt>
    omp_grind_live_proof_pad.py -- Session-scoped grind-loop scratchpad helper for live omp verification.
                           Run directly:  python .claude/helpers/omp_grind_live_proof_pad.py --session-id <id>
    omp_rpc_client.py       -- JSON-RPC v2 client and 13-tool HostToolDispatcher for omp --mode rpc.
                           Run directly:  python .claude/helpers/omp_rpc_client.py --self-test

All public symbols are lazily imported on first access to avoid loading
all 30+ submodules when only a few are needed.
"""

from __future__ import annotations

import importlib
from typing import Any

# Mapping: public_name -> (submodule, real_attribute_name)
# When real_attribute_name is None, the public_name is the same as the attribute.
_LAZY_IMPORTS: dict[str, tuple[str, str | None]] = {
    # analyzed_files_db
    "AnalyzedFileRecord": (".analyzed_files_db", None),
    "AnalyzedFilesDB": (".analyzed_files_db", None),
    "open_analyzed_files_db": (".analyzed_files_db", None),
    # individual_analysis_db
    "FileInfoRecord": (".individual_analysis_db", None),
    "FunctionRecord": (".individual_analysis_db", None),
    "FunctionWithModuleInfo": (".individual_analysis_db", None),
    "IndividualAnalysisDB": (".individual_analysis_db", None),
    "LIKE_ESCAPE": (".individual_analysis_db", None),
    "Page": (".individual_analysis_db", None),
    "RECOMMENDED_FUNCTION_INDEXES": (".individual_analysis_db", None),
    "escape_like": (".individual_analysis_db", None),
    "import_function_name": (".individual_analysis_db", None),
    "import_source_dll": (".individual_analysis_db", None),
    "open_individual_analysis_db": (".individual_analysis_db", None),
    "parse_json_safe": (".individual_analysis_db", None),
    "ACCEPTED_SCHEMA_VERSIONS": (".individual_analysis_db", None),
    "LATEST_KNOWN_SCHEMA_VERSION": (".individual_analysis_db", None),
    "IMPORT_ROW_KEYS": (".individual_analysis_db", None),
    "GLOBALS_ROW_KEYS": (".individual_analysis_db", None),
    "SEGMENTS_TABLE": (".individual_analysis_db", None),
    "FUNCTION_XREFS_TABLE": (".individual_analysis_db", None),
    "MAX_SEGMENT_DECOMPRESS_BYTES": (".individual_analysis_db", None),
    "DECOMPILATION_FAILURE_EXACT": (".individual_analysis_db", None),
    "DECOMPILATION_FAILURE_PREFIX": (".individual_analysis_db", None),
    "DECOMPILATION_FAILURE_SQL_FILTER": (".individual_analysis_db", None),
    "DECOMPILATION_FAILURE_SQL_MATCH": (".individual_analysis_db", None),
    "to_unsigned_ea": (".individual_analysis_db", None),
    "to_sqlite_int64": (".individual_analysis_db", None),
    "is_decompilation_failure": (".individual_analysis_db", None),
    "has_real_decompiled": (".individual_analysis_db", None),
    "is_json_sentinel_dict": (".individual_analysis_db", None),
    "is_analysis_warning": (".individual_analysis_db", None),
    "partition_analysis_diagnostics": (".individual_analysis_db", None),
    "parse_vtable_context_classes": (".individual_analysis_db", None),
    "IDA_FUNC_LIB": (".individual_analysis_db", None),
    "IDA_FUNC_THUNK": (".individual_analysis_db", None),
    "is_vtable_slot_function": (".individual_analysis_db", None),
    "strip_ea_prefix": (".assembly_prefix", None),
    "strip_ea_prefix_multiline": (".assembly_prefix", None),
    "has_ea_prefix": (".assembly_prefix", None),
    # function_index
    "LIBRARY_TAGS": (".function_index", None),
    "add_app_only_argument": (".function_index", None),
    "build_id_map": (".function_index", None),
    "compute_stats": (".function_index", None),
    "filter_application_functions": (".function_index", None),
    "filter_decompiled": (".function_index", None),
    "filter_by_library": (".function_index", None),
    "get_address": (".function_index", None),
    "get_asm_files": (".function_index", None),
    "get_function_id": (".function_index", None),
    "get_files": (".function_index", None),
    "get_library_tag": (".function_index", None),
    "get_library_tag_for_function": (".function_index", None),
    "get_primary_asm_file": (".function_index", None),
    "get_primary_file": (".function_index", None),
    "has_assembly": (".function_index", None),
    "has_decompiled": (".function_index", None),
    "is_application_function": (".function_index", None),
    "is_flirt_lib": (".function_index", None),
    "is_library_function": (".function_index", None),
    "list_extracted_modules": (".function_index", None),
    "load_all_function_indexes": (".function_index", None),
    "load_function_index": (".function_index", None),
    "load_function_index_for_db": (".function_index", None),
    "lookup_function": (".function_index", None),
    "search_index": (".function_index", None),
    "apply_db_function_ids": (".function_index", None),
    "resolve_asm_file": (".function_index", None),
    "resolve_function_batch": (".function_index", None),
    "resolve_function_file": (".function_index", None),
    "resolve_module_dir": (".function_index", None),
    "function_index_path": (".function_index", None),
    "EXTRACT_ROW_KEYS": (".extract_payload", None),
    "function_record_to_extract_dict": (".extract_payload", None),
    "parse_slice_spec": (".extract_payload", None),
    # api_taxonomy
    "API_TAXONOMY": (".api_taxonomy", None),
    "DISPATCH_KEYWORDS": (".api_taxonomy", None),
    "SECURITY_API_CATEGORIES": (".api_taxonomy", None),
    "classify_api": (".api_taxonomy", None),
    "classify_api_fingerprint": (".api_taxonomy", None),
    "classify_api_security": (".api_taxonomy", None),
    "classify_from_json": (".api_taxonomy", None),
    "get_dangerous_api_prefixes": (".api_taxonomy", None),
    "get_dangerous_api_set": (".api_taxonomy", None),
    "is_in_dangerous_apis_json": (".api_taxonomy", None),
    # config
    "get_config_value": (".config", None),
    "invalidate_config_cache": (".config", None),
    "load_config": (".config", None),
    # db_paths
    "_resolve_db_path": (".db_paths", "resolve_db_path"),
    "resolve_db_path_auto": (".db_paths", None),
    "_resolve_module_db": (".db_paths", "resolve_module_db"),
    "resolve_module_db_auto": (".db_paths", None),
    "_resolve_tracking_db": (".db_paths", "resolve_tracking_db"),
    "resolve_tracking_db_auto": (".db_paths", None),
    "safe_long_path": (".db_paths", None),
    "safe_makedirs": (".db_paths", None),
    # function_resolver
    "resolve_function": (".function_resolver", None),
    "search_functions_by_pattern": (".function_resolver", None),
    "lookup_db_function_id": (".function_resolver", None),
    # type_constants
    "IDA_TO_C_TYPE": (".type_constants", None),
    "SIZE_TO_C_TYPE": (".type_constants", None),
    "TYPE_SIZES": (".type_constants", None),
    # mangled_names
    "parse_class_from_mangled": (".mangled_names", None),
    # errors
    "ScriptError": (".errors", None),
    "ErrorCode": (".errors", None),
    "db_error_handler": (".errors", None),
    "emit_error": (".errors", None),
    "log_error": (".errors", None),
    "log_warning": (".errors", None),
    "safe_parse_args": (".errors", None),
    # json_output
    "emit_json": (".json_output", None),
    "emit_json_list": (".json_output", None),
    "should_force_json": (".json_output", None),
    # cache
    "cache_result": (".cache", None),
    "cache_stats": (".cache", None),
    "clear_cache": (".cache", None),
    "clear_cache_for_db": (".cache", None),
    "evict_stale": (".cache", None),
    "get_cached": (".cache", None),
    # callgraph
    "CallGraph": (".callgraph", None),
    # script_runner
    "find_agent_script": (".script_runner", None),
    "find_skill_script": (".script_runner", None),
    "get_agents_dir": (".script_runner", None),
    "get_runtime_root": (".script_runner", None),
    "get_skills_dir": (".script_runner", None),
    "get_workspace_args": (".script_runner", None),
    "get_workspace_root": (".script_runner", None),
    "load_skill_module": (".script_runner", None),
    "run_skill_script": (".script_runner", None),
    # pipeline_schema
    "OptionSpec": (".pipeline_schema", None),
    "PipelineDef": (".pipeline_schema", None),
    "PipelineSettings": (".pipeline_schema", None),
    "ResolvedModule": (".pipeline_schema", None),
    "STEP_REGISTRY": (".pipeline_schema", None),
    "StepConfig": (".pipeline_schema", None),
    "StepDef": (".pipeline_schema", None),
    "load_pipeline": (".pipeline_schema", None),
    "render_output_path": (".pipeline_schema", None),
    "resolve_modules": (".pipeline_schema", None),
    "validate_pipeline": (".pipeline_schema", None),
    # pipeline_executor
    "BatchResult": (".pipeline_executor", None),
    "ModuleResult": (".pipeline_executor", None),
    "StepResult": (".pipeline_executor", None),
    "dispatch_goal_step": (".pipeline_executor", None),
    "dispatch_skill_step": (".pipeline_executor", None),
    "execute_module": (".pipeline_executor", None),
    "execute_pipeline": (".pipeline_executor", None),
    "write_batch_manifest": (".pipeline_executor", None),
    "write_batch_summary": (".pipeline_executor", None),
    # module_profile
    "load_module_profile": (".module_profile", None),
    "load_all_profiles": (".module_profile", None),
    "load_profile_for_db": (".module_profile", None),
    "get_noise_ratio": (".module_profile", None),
    "get_technology_flags": (".module_profile", None),
    "get_flirt_lib_count": (".module_profile", None),
    "get_flirt_lib_ratio": (".module_profile", None),
    "get_gs_cookie_coverage": (".module_profile", None),
    # session_utils
    "read_hook_input": (".session_utils", None),
    "resolve_session_id": (".session_utils", None),
    "sanitize_session_id": (".session_utils", None),
    "resolve_hook_workspace_and_agent": (".session_utils", None),
    "scratchpad_path": (".session_utils", None),
    "SCRATCHPADS_DIR": (".session_utils", None),
    # batch_operations
    "batch_extract_function_data": (".batch_operations", None),
    "batch_resolve_functions": (".batch_operations", None),
    "batch_resolve_xref_targets": (".batch_operations", None),
    "load_all_functions_slim": (".batch_operations", None),
    "load_function_record": (".batch_operations", None),
    # cross_module_graph
    "CrossModuleGraph": (".cross_module_graph", None),
    "ModuleResolver": (".cross_module_graph", None),
    # import_export_index
    "ExportEntry": (".import_export_index", None),
    "ImportEntry": (".import_export_index", None),
    "ImportExportIndex": (".import_export_index", None),
    # param_risk
    "PARAM_TYPE_PATTERNS": (".param_risk", None),
    "BUFFER_SIZE_PAIR_PATTERNS": (".param_risk", None),
    "describe_parameter_surface": (".param_risk", None),
    # progress
    "ProgressReporter": (".progress", None),
    "progress_iter": (".progress", None),
    "status_message": (".progress", None),
    # validation
    "ValidationResult": (".validation", None),
    "WorkspaceDataStatus": (".validation", None),
    "validate_analysis_db": (".validation", None),
    "validate_depth": (".validation", None),
    "validate_tracking_db": (".validation", None),
    "validate_function_index": (".validation", None),
    "validate_function_id": (".validation", None),
    "validate_positive_int": (".validation", None),
    "validate_workspace_data": (".validation", None),
    "quick_validate": (".validation", None),
    # agent_common
    "AgentBase": (".agent_common", None),
    "AgentOrchestrator": (".agent_common", None),
    "AgentStep": (".agent_common", None),
    "AgentStepResult": (".agent_common", None),
    # api_taxonomy (import-prefix utilities)
    "strip_import_prefix": (".api_taxonomy", None),
    "IMP_PREFIX_RE": (".api_taxonomy", None),
    # calling_conventions
    "ASM_PTR_SIZES": (".calling_conventions", None),
    "ASM_REG_SIZES": (".calling_conventions", None),
    "PARAM_REGISTERS": (".calling_conventions", None),
    "PARAM_REGS_X64": (".calling_conventions", None),
    "REGISTER_TO_PARAM": (".calling_conventions", None),
    "STACK_REGS": (".calling_conventions", None),
    "param_name_for": (".calling_conventions", None),
    # decompiled_parser
    "extract_balanced_parens": (".decompiled_parser", None),
    "extract_function_calls": (".decompiled_parser", None),
    "split_arguments": (".decompiled_parser", None),
    # struct_scanner
    "merge_scanned_struct_fields": (".struct_scanner", "merge_struct_fields"),
    "parse_signature_params": (".struct_scanner", None),
    "scan_assembly_struct_accesses": (".struct_scanner", None),
    "scan_batch_struct_accesses": (".struct_scanner", None),
    # workspace_validation
    "WorkspaceValidationResult": (".workspace_validation", None),
    "validate_workspace_run": (".workspace_validation", None),
    # module_discovery
    "ModuleDir": (".module_discovery", None),
    "ModuleDb": (".module_discovery", None),
    "iter_module_dirs": (".module_discovery", None),
    "iter_module_dbs": (".module_discovery", None),
    "db_stem_from_filename": (".module_discovery", None),
    "dir_name_to_file_name": (".module_discovery", None),
    "normalize_module_name": (".module_discovery", None),
    "get_tracking_db_path": (".module_discovery", None),
    # workspace (run-directory I/O primitives)
    "create_run_dir": (".workspace", None),
    "list_runs": (".workspace", None),
    "write_results": (".workspace", None),
    "read_results": (".workspace", None),
    "read_step_payload": (".workspace", None),
    "read_summary": (".workspace", None),
    "get_step_paths": (".workspace", None),
    "update_manifest": (".workspace", None),
    # workspace_bootstrap
    "prepare_step": (".workspace_bootstrap", None),
    "complete_step": (".workspace_bootstrap", None),
    # sddl_parser
    "ParsedACE": (".sddl_parser", None),
    "parse_sddl_aces": (".sddl_parser", None),
    "effective_permissions_for_sid": (".sddl_parser", None),
    # command_validation
    "CommandValidationResult": (".command_validation", None),
    "command_preflight": (".command_validation", None),
    "validate_command_args": (".command_validation", None),
    "validate_function_arg": (".command_validation", None),
    "validate_module": (".command_validation", None),
    "parse_function_name_list": (".command_validation", None),
    "load_function_names_from_file": (".command_validation", None),
    "validate_functions_list": (".command_validation", None),
    # finding_schema
    "Finding": (".finding_schema", None),
    "from_taint_finding": (".finding_schema", None),
    "from_memory_finding": (".finding_schema", None),
    "from_logic_finding": (".finding_schema", None),
    "normalize_scanner_output": (".finding_schema", None),
    # finding_merge
    "merge_findings": (".finding_merge", None),
    "deduplicate": (".finding_merge", "deduplicate"),
    "findings_summary": (".finding_merge", None),
    # rpc_index
    "RpcIndex": (".rpc_index", None),
    "RpcInterface": (".rpc_index", None),
    "get_rpc_index": (".rpc_index", None),
    "invalidate_rpc_index": (".rpc_index", None),
    # rpc_stub_parser
    "RpcParameter": (".rpc_stub_parser", None),
    "RpcProcedureSignature": (".rpc_stub_parser", None),
    "RpcStubFile": (".rpc_stub_parser", None),
    "parse_stub_file": (".rpc_stub_parser", None),
    "load_stubs_from_directory": (".rpc_stub_parser", None),
    # winrt_index
    "WinrtIndex": (".winrt_index", None),
    "WinrtServer": (".winrt_index", None),
    "WinrtInterface": (".winrt_index", None),
    "WinrtMethod": (".winrt_index", None),
    "WinrtAccessContext": (".winrt_index", None),
    "get_winrt_index": (".winrt_index", None),
    "invalidate_winrt_index": (".winrt_index", None),
    # com_index
    "ComIndex": (".com_index", None),
    "ComServer": (".com_index", None),
    "ComInterface": (".com_index", None),
    "ComMethod": (".com_index", None),
    "ComAccessContext": (".com_index", None),
    "get_com_index": (".com_index", None),
    "invalidate_com_index": (".com_index", None),
    # ipc_workspace
    "discover_workspace_ipc_servers": (".ipc_workspace", None),
    # findings_store
    "FindingsStore":         (".findings_store", None),
    "upsert_finding":        (".findings_store", None),
    "load_findings":         (".findings_store", None),
    "load_findings_for_run": (".findings_store", None),
    "update_verification":   (".findings_store", None),
    "update_exploitability": (".findings_store", None),
    "purge_old_findings":    (".findings_store", None),
    "get_summary":           (".findings_store", "get_summary"),
    # report_comparison
    "discover_reports":          (".report_comparison", None),
    "load_findings_json":        (".report_comparison", None),
    "compare_findings":          (".report_comparison", None),
    "format_comparison_section": (".report_comparison", None),
    # taint_helpers
    "TaintContext": (".taint_helpers", None),
    "classify_sink": (".taint_helpers", None),
    "classify_module_trust": (".taint_helpers", None),
    "classify_trust_transition": (".taint_helpers", None),
    "resolve_tainted_params": (".taint_helpers", None),
    "resolve_vtable_callees": (".taint_helpers", None),
    "detect_rpc_boundaries": (".taint_helpers", None),
    "detect_return_taint": (".taint_helpers", None),
    "find_return_assignment_targets": (".taint_helpers", None),
    "SINK_SEVERITY": (".taint_helpers", None),
    "SOURCE_SEVERITY": (".taint_helpers", None),
    "TRUST_LEVELS": (".taint_helpers", None),
    "TRUST_LEVEL_RANK": (".taint_helpers", None),
    # ipc_audit_common
    "build_group_callgraph": (".ipc_audit_common", None),
    "build_handler_delegation_map": (".ipc_audit_common", None),
    "deduplicate_must_analyze_worklist": (".ipc_audit_common", None),
    "detect_global_access_check_flags": (".ipc_audit_common", None),
    "detect_thin_wrappers": (".ipc_audit_common", None),
    "discover_ipc_entry_points": (".ipc_audit_common", None),
    "expand_dangerous_helper_callers": (".ipc_audit_common", None),
    "extract_service_invariants": (".ipc_audit_common", None),
    "is_delay_load_stub": (".ipc_audit_common", None),
    "load_classification_summary": (".ipc_audit_common", None),
    "load_module_metadata": (".ipc_audit_common", None),
    "match_vulnerability_patterns": (".ipc_audit_common", None),
    "preload_code": (".ipc_audit_common", None),
    "preload_cross_module_code": (".ipc_audit_common", None),
    "resolve_dispatch_table_opnums": (".ipc_audit_common", None),
    "subdivide_large_group": (".ipc_audit_common", None),
    # security_patterns
    "analyze_method_security_deep": (".security_patterns", None),
    "analyze_method_security_shallow": (".security_patterns", None),
    "build_indirect_call_map": (".security_patterns", None),
    "detect_indirect_dangerous_calls": (".security_patterns", None),
    "extract_callee_names": (".security_patterns", None),
    "infer_auth_level": (".security_patterns", None),
    # dispatch_table_discovery
    "DispatchIndexPolicy": (".dispatch_table_discovery", None),
    "DispatchSite": (".dispatch_table_discovery", None),
    "DispatchSlot": (".dispatch_table_discovery", None),
    "DispatchTable": (".dispatch_table_discovery", None),
    "discover_dispatch_tables": (".dispatch_table_discovery", None),
    "emit_handlers_for_tables": (".dispatch_table_discovery", None),
    "find_dispatch_sites": (".dispatch_table_discovery", None),
    "resolve_dispatch_slots": (".dispatch_table_discovery", None),
    # callgraph_classify
    "classify_callgraph_node": (".callgraph_classify", None),
    # symbol_aliases
    "ModuleAliasTable": (".symbol_aliases", None),
    "SymbolAlias": (".symbol_aliases", None),
    "get_aliases_for_va": (".symbol_aliases", None),
    "invalidate_symbol_alias_cache": (".symbol_aliases", None),
    "load_module_symbol_aliases": (".symbol_aliases", None),
    "resolve_alias_to_vas": (".symbol_aliases", None),
    # module_name
    "normalize_module_stem": (".module_name", None),
    # scratchpad
    "create_scratchpad": (".scratchpad", None),
    "update_scratchpad": (".scratchpad", None),
    "close_scratchpad": (".scratchpad", None),
    "resolve_session_id_for_scratchpad": (".scratchpad", None),
    "registered_scratchpad_path": (".scratchpad", None),
    # assembly_citation
    "instruction_fragments": (".assembly_citation", None),
    "instruction_in_assembly": (".assembly_citation", None),
    "normalize_hex_variants": (".assembly_citation", None),
    # data_flow_tracer
    "trace_function_field_lifecycle": (".data_flow_tracer", "trace_field_lifecycle"),
    # field_lifecycle_tracer
    "trace_field_lifecycle": (".field_lifecycle_tracer", None),
    # write_large_file
    "abort_staging": (".write_large_file", None),
    "confine_path": (".write_large_file", None),
    "exec_and_write_json": (".write_large_file", None),
    "finalize_parts": (".write_large_file", None),
    "load_b64_parts": (".write_large_file", None),
    # workflow_artifacts
    "catalog_workflow_artifacts": (".workflow_artifacts", None),
    "search_workflow_artifacts": (".workflow_artifacts", None),
    "show_workflow_artifact": (".workflow_artifacts", None),
}
# Standalone CLI scripts (not importable library modules):
#   json_extract -- run via: python .claude/helpers/json_extract.py <file> <key>

__all__ = list(_LAZY_IMPORTS.keys())


def __getattr__(name: str) -> Any:
    entry = _LAZY_IMPORTS.get(name)
    if entry is None:
        raise AttributeError(f"module 'helpers' has no attribute {name!r}")
    module_path, real_name = entry
    mod = importlib.import_module(module_path, __package__)
    attr = getattr(mod, real_name if real_name is not None else name)
    globals()[name] = attr
    return attr
