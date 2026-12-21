"""Prepare per-group callgraph context for AI-driven COM security auditing.

Discovers all COM handler methods, groups them by security posture using
code-level security pattern analysis combined with COM index server metadata,
and builds a separate callgraph context for each group.  Each group context
contains the forward call tree, traversal plan, and optionally preloaded code
for depth 0+1 MUST_READ functions.

IPC edges (RPC/COM/WinRT) are NOT injected into the BFS -- they would pull
in every lateral handler and bloat the graph.  Do NOT call
``inject_all_ipc_edges()``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))

from _common import (
    CrossModuleGraph,
    ErrorCode,
    db_error_handler,
    emit_error,
    emit_json,
    load_function_index_for_db,
    open_individual_analysis_db,
    open_scoped_cross_module_graph,
    resolve_db_path,
    resolve_tracking_db,
    safe_parse_args,
    status_message,
)
from _security_analysis import (
    analyze_method_security_deep,
    infer_com_security_posture,
)
from helpers.individual_analysis_db.records import has_real_decompiled
from helpers.ipc_audit_common import (
    build_group_callgraph,
    discover_ipc_entry_points,
    extract_service_invariants,
    preload_code,
    subdivide_large_group,
)


def _group_com_methods(
    db_path: str,
    com_entries: list[dict],
    module_name: str,
) -> dict[str, list[dict]]:
    """Group COM methods by inferred security posture using depth-4 analysis.

    Loads COM server metadata from the COM index to determine each server's
    risk tier, privilege level, and launch permissions.  Combines this with
    code-level security analysis to produce a security posture per method.
    """
    from helpers.com_index import get_com_index

    idx = get_com_index()
    servers = idx.get_servers_for_module(module_name)

    if not servers:
        status_message(f"  No COM servers found in index for {module_name} -- using default risk tier")

    server_map: dict[str, Any] = {}
    for srv in servers:
        for m in srv.methods_flat:
            server_map[m.name] = srv
            server_map[m.short_name] = srv

    groups: dict[str, list[dict]] = {}
    for ep in com_entries:
        fname = ep.get("function_name", "")
        fid = ep.get("function_id")

        identifier = fid if fid is not None else fname
        security = analyze_method_security_deep(db_path, identifier, max_depth=4)

        short_name = fname.rsplit("::", 1)[-1] if "::" in fname else fname
        srv = server_map.get(fname) or server_map.get(short_name)

        if srv is not None:
            server_metadata = {
                "risk_tier": srv.best_risk_tier,
                "runs_as_system": srv.runs_as_system,
                "can_elevate": srv.can_elevate,
                "is_out_of_process": srv.is_out_of_process,
                "has_permissive_launch": srv.has_permissive_launch,
            }
        else:
            server_metadata = {
                "risk_tier": "low",
                "runs_as_system": False,
                "can_elevate": False,
                "is_out_of_process": False,
                "has_permissive_launch": False,
            }

        posture = infer_com_security_posture(security, server_metadata)

        method_info = {
            "function_name": fname,
            "function_id": fid,
            "clsid": ep.get("com_clsid", ""),
            "security": security,
            "security_posture": posture,
        }
        groups.setdefault(posture, []).append(method_info)

    return groups


def _load_groups_from_threat_model(
    threat_model_path: str,
    com_entries: list[dict],
) -> dict[str, list[dict]]:
    """Load pre-computed security-posture groups from a threat model JSON file."""
    data = json.loads(Path(threat_model_path).read_text(encoding="utf-8"))
    if "stdout" in data and isinstance(data["stdout"], dict):
        data = data["stdout"]

    analyzed = data.get("analyzed_methods", [])

    entry_map: dict[str, dict] = {}
    for ep in com_entries:
        entry_map[ep.get("function_name", "")] = ep

    groups: dict[str, list[dict]] = {}
    for method in analyzed:
        fname = method.get("function_name", "")
        posture = method.get("security_posture", "unknown")

        ep = entry_map.get(fname, {})
        method_info = {
            "function_name": fname,
            "function_id": method.get("function_id") or ep.get("function_id"),
            "clsid": method.get("clsid") or ep.get("com_clsid", ""),
            "security": method.get("security", {}),
            "security_posture": posture,
        }
        groups.setdefault(posture, []).append(method_info)

    final_groups: dict[str, list[dict]] = {}
    for gk, methods in groups.items():
        final_groups.update(subdivide_large_group(gk, methods, "com"))
    return final_groups


# ---------------------------------------------------------------------------
# Main context preparation
# ---------------------------------------------------------------------------

def prepare_com_audit_context(
    db_path: str,
    max_depth: int = 4,
    with_code: bool = False,
    function_name: str | None = None,
    threat_model_path: str | None = None,
) -> dict[str, Any]:
    """Prepare per-group callgraph context for COM security auditing.

    When function_name is provided, only that method is analyzed (single-method
    group).  Otherwise all COM methods are discovered and grouped by security
    posture.
    """
    status_message("Discovering COM methods...")
    com_entries = discover_ipc_entry_points(db_path, entry_type_filter="COM")

    if not com_entries:
        emit_error("No COM handler entry points found", ErrorCode.NO_DATA)

    if function_name:
        matched = [ep for ep in com_entries if ep.get("function_name") == function_name]
        if not matched:
            matched = [
                ep for ep in com_entries
                if function_name.lower() in ep.get("function_name", "").lower()
            ]
        if not matched:
            emit_error(
                f"COM method '{function_name}' not found among {len(com_entries)} handlers",
                ErrorCode.NOT_FOUND,
            )
        com_entries = matched
        status_message(f"Single-function mode: analyzing {com_entries[0]['function_name']}")

    metadata = {}
    with db_error_handler(db_path, "loading module metadata"):
        with open_individual_analysis_db(db_path) as db:
            fi = db.get_file_info()
            if fi:
                metadata = {
                    "file_name": fi.file_name or "",
                    "file_description": fi.file_description or "",
                }

    target_module = metadata.get("file_name", "")

    status_message("Extracting service invariants...")
    invariants = extract_service_invariants(db_path, target_module)

    if threat_model_path:
        status_message("Using pre-computed groups from threat model (skipping depth-4 re-analysis)...")
        method_groups = _load_groups_from_threat_model(threat_model_path, com_entries)
    else:
        status_message(f"Found {len(com_entries)} COM methods, analyzing security patterns (depth 4)...")
        method_groups = _group_com_methods(db_path, com_entries, target_module)

    status_message("Loading function index...")
    try:
        func_index = load_function_index_for_db(db_path)
    except Exception:
        status_message("  Warning: could not load function index -- classification may be degraded")
        func_index = None

    status_message("Building cross-module callgraph...")

    group_contexts: dict[str, dict] = {}
    with open_scoped_cross_module_graph(db_path, target_module) as graph:
        for posture, methods in method_groups.items():
            method_names = [m["function_name"] for m in methods]
            status_message(
                f"  Building callgraph for [{posture}] group "
                f"({len(method_names)} methods)..."
            )

            callgraph = build_group_callgraph(
                graph, target_module, method_names, max_depth, func_index,
            )

            preloaded_code = {}
            if with_code:
                status_message(f"  Preloading code for [{posture}] MUST_READ depth 0+1...")
                preloaded_code = preload_code(db_path, callgraph)

            if with_code and threat_model_path:
                try:
                    tm_data = json.loads(Path(threat_model_path).read_text(encoding="utf-8"))
                    if "stdout" in tm_data and isinstance(tm_data["stdout"], dict):
                        tm_data = tm_data["stdout"]
                    for cb in tm_data.get("security_callbacks", tm_data.get("activation_filters", [])):
                        cb_code = cb.get("decompiled_code", "")
                        if has_real_decompiled(cb_code) and target_module:
                            key = f"{target_module}::{cb['function_name']}"
                            if key not in preloaded_code:
                                preloaded_code[key] = {
                                    "function_name": cb["function_name"],
                                    "function_id": cb.get("function_id"),
                                    "decompiled_code": cb_code,
                                    "assembly_code": "",
                                    "function_signature": cb.get("function_signature", ""),
                                    "function_signature_extended": cb.get("function_signature", ""),
                                    "string_literals": [],
                                    "outbound_xrefs": cb.get("outbound_xrefs", []),
                                    "inbound_xrefs": [],
                                }
                except Exception:
                    pass

            group_contexts[posture] = {
                "security_posture": posture,
                "methods": methods,
                "method_count": len(methods),
                "callgraph": callgraph,
                "traversal_plan": callgraph.get("traversal_plan", {}),
                "preloaded_code": preloaded_code if preloaded_code else None,
            }

    total_must_read = sum(
        ctx["callgraph"]["stats"]["must_read"]
        for ctx in group_contexts.values()
    )

    result: dict[str, Any] = {
        "status": "ok",
        "module": target_module,
        "db_path": db_path,
        "max_depth": max_depth,
        "total_com_methods": len(com_entries),
        "group_count": len(group_contexts),
        "groups": group_contexts,
        "service_invariants": invariants,
        "_summary": {
            "module": target_module,
            "total_com_methods": len(com_entries),
            "group_count": len(group_contexts),
            "groups": {
                posture: {
                    "method_count": ctx["method_count"],
                    "must_read": ctx["callgraph"]["stats"]["must_read"],
                    "total_nodes": ctx["callgraph"]["stats"]["total_nodes"],
                }
                for posture, ctx in group_contexts.items()
            },
            "total_must_read": total_must_read,
            "max_depth": max_depth,
        },
    }
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare per-group callgraph context for COM security auditing"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument(
        "--function", dest="function_name",
        help="Audit a specific COM method (creates single-method group)",
    )
    parser.add_argument(
        "--depth", type=int, default=4,
        help="Max callgraph depth (default: 4)",
    )
    parser.add_argument(
        "--with-code", action="store_true",
        help="Preload code for depth 0+1 MUST_READ functions",
    )
    parser.add_argument("--json", action="store_true", help="JSON output mode")
    parser.add_argument("--threat-model-path",
                        help="Path to pre-computed threat model JSON (skips depth-4 re-analysis)")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    result = prepare_com_audit_context(
        db_path,
        max_depth=args.depth,
        with_code=args.with_code,
        function_name=args.function_name,
        threat_model_path=args.threat_model_path,
    )

    if args.json:
        emit_json(result)
    else:
        print(f"=== COM Audit Context: {result['module']} ===")
        print(f"  Total COM methods: {result['total_com_methods']}")
        print(f"  Posture groups:    {result['group_count']}")
        print(f"  Max depth:         {result['max_depth']}")
        print()
        for posture, ctx in result.get("groups", {}).items():
            stats = ctx["callgraph"]["stats"]
            print(f"  [{posture}] {ctx['method_count']} methods"
                  f" | {stats['must_read']} MUST_READ"
                  f" | {stats['total_nodes']} total nodes")
            for m in ctx["methods"]:
                print(f"    - {m['function_name']}")


if __name__ == "__main__":
    main()
