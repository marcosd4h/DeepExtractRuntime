"""Helpers for querying and optimizing individual analysis databases."""

from .db import (
    ACCEPTED_SCHEMA_VERSIONS,
    GLOBALS_ROW_KEYS,
    GLOBALS_TABLE,
    IMPORT_ROW_KEYS,
    IMPORTS_TABLE,
    IndividualAnalysisDB,
    LATEST_KNOWN_SCHEMA_VERSION,
    LIKE_ESCAPE,
    RECOMMENDED_FUNCTION_INDEXES,
    escape_like,
    import_function_name,
    import_source_dll,
    open_individual_analysis_db,
)
from .records import (
    FileInfoRecord,
    FunctionRecord,
    FunctionWithModuleInfo,
    Page,
    parse_json_safe,
)

__all__ = [
    "ACCEPTED_SCHEMA_VERSIONS",
    "FileInfoRecord",
    "FunctionRecord",
    "FunctionWithModuleInfo",
    "GLOBALS_ROW_KEYS",
    "GLOBALS_TABLE",
    "IMPORT_ROW_KEYS",
    "IMPORTS_TABLE",
    "IndividualAnalysisDB",
    "LATEST_KNOWN_SCHEMA_VERSION",
    "LIKE_ESCAPE",
    "Page",
    "RECOMMENDED_FUNCTION_INDEXES",
    "escape_like",
    "import_function_name",
    "import_source_dll",
    "open_individual_analysis_db",
    "parse_json_safe",
]
