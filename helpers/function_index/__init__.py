"""Helpers for querying function_index.json files."""

from .index import (
    EXTRACTED_CODE_DIR,
    FUNCTION_INDEX_FILENAME,
    LIBRARY_TAGS,
    WORKSPACE_ROOT,
    add_app_only_argument,
    build_id_map,
    compute_stats,
    filter_application_functions,
    filter_decompiled,
    filter_by_library,
    function_index_path,
    get_files,
    get_function_id,
    get_library_tag,
    get_library_tag_for_function,
    get_primary_file,
    group_by_file,
    group_by_library,
    has_assembly,
    has_decompiled,
    is_application_function,
    is_library_function,
    list_extracted_modules,
    load_all_function_indexes,
    load_function_index,
    load_function_index_for_db,
    lookup_function,
    search_index,
    apply_db_function_ids,
    resolve_function_batch,
    resolve_function_file,
    resolve_module_dir,
)


def __getattr__(name: str):
    # Lazy: function_resolver imports this package at module load.
    if name == "lookup_db_function_id":
        from helpers.function_resolver import lookup_db_function_id
        return lookup_db_function_id
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "EXTRACTED_CODE_DIR",
    "FUNCTION_INDEX_FILENAME",
    "LIBRARY_TAGS",
    "WORKSPACE_ROOT",
    "add_app_only_argument",
    "build_id_map",
    "compute_stats",
    "filter_application_functions",
    "filter_decompiled",
    "filter_by_library",
    "function_index_path",
    "get_files",
    "get_function_id",
    "get_library_tag",
    "get_library_tag_for_function",
    "get_primary_file",
    "group_by_file",
    "group_by_library",
    "has_assembly",
    "has_decompiled",
    "is_application_function",
    "is_library_function",
    "list_extracted_modules",
    "load_all_function_indexes",
    "load_function_index",
    "load_function_index_for_db",
    "lookup_function",
    "lookup_db_function_id",
    "search_index",
    "apply_db_function_ids",
    "resolve_function_batch",
    "resolve_function_file",
    "resolve_module_dir",
]
