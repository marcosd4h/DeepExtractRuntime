"""Shared utilities for the winrt-security-audit skill.

Provides workspace bootstrap, DB path resolution, and re-exports of helpers
used by the WinRT threat model and context preparation scripts.  This skill does
NOT import API taxonomy lists, taint analysis, or scoring models -- all
vulnerability detection decisions are made by the LLM agent, not by
programmatic pattern matching.
"""

from __future__ import annotations

import sys
from pathlib import Path

_AGENT_DIR = str(Path(__file__).resolve().parents[3])
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)

from skills._shared import bootstrap, make_db_resolvers

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = bootstrap(__file__)
resolve_db_path, resolve_tracking_db = make_db_resolvers(WORKSPACE_ROOT)

from helpers import (  # noqa: E402
    emit_error,
    load_function_index_for_db,
    open_individual_analysis_db,
    parse_json_safe,
)
from helpers.cross_module_graph import CrossModuleGraph, ModuleResolver  # noqa: E402
from helpers.errors import ErrorCode, db_error_handler, safe_parse_args  # noqa: E402
from helpers.function_index import (  # noqa: E402
    filter_application_functions,
    is_application_function,
    is_library_function,
)
from helpers.json_output import emit_json  # noqa: E402
from helpers.progress import status_message  # noqa: E402
from helpers.workspace import read_results, read_step_payload  # noqa: E402
from helpers.workspace_bootstrap import complete_step  # noqa: E402


def open_scoped_cross_module_graph(db_path: str, target_module: str) -> CrossModuleGraph:
    """Open CrossModuleGraph scoped to *target_module* and its direct imports."""
    from helpers.callgraph import CallGraph

    tracking_db = resolve_tracking_db()
    scoped: set[str] = {target_module} if target_module else set()
    try:
        with open_individual_analysis_db(db_path) as db:
            for imp in (db.get_imports() if hasattr(db, "get_imports") else []):
                imp_mod = imp.get("module_name") if isinstance(imp, dict) else getattr(imp, "module_name", None)
                if imp_mod:
                    scoped.add(imp_mod)
    except Exception:
        pass
    if tracking_db and scoped:
        graph = CrossModuleGraph.from_tracking_db(tracking_db=tracking_db, modules=sorted(scoped))
    elif tracking_db:
        graph = CrossModuleGraph.from_tracking_db(tracking_db=tracking_db)
    else:
        graph = CrossModuleGraph()
    if target_module and graph.get_module_graph(target_module) is None:
        graph._graphs[target_module.lower()] = CallGraph.from_db(db_path)
        graph._build_module_deps()
    return graph


__all__ = [
    "CrossModuleGraph",
    "ErrorCode",
    "ModuleResolver",
    "SCRIPT_DIR",
    "WORKSPACE_ROOT",
    "complete_step",
    "db_error_handler",
    "emit_error",
    "emit_json",
    "filter_application_functions",
    "is_application_function",
    "is_library_function",
    "load_function_index_for_db",
    "open_individual_analysis_db",
    "open_scoped_cross_module_graph",
    "parse_json_safe",
    "read_results",
    "read_step_payload",
    "resolve_db_path",
    "resolve_tracking_db",
    "safe_parse_args",
    "status_message",
]
