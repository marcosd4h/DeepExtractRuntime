"""Prepare per-group callgraph context for AI-driven RPC security auditing.

Discovers all RPC handler methods, groups them by authentication level using
security pattern analysis, and builds a separate callgraph context for each
group.  Each group context contains the forward call tree, traversal plan,
and optionally preloaded code for depth 0+1 MUST_READ functions.

IPC edges (RPC/COM/WinRT) are NOT injected into the BFS -- they would pull
in every lateral handler and bloat the graph.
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
from helpers.individual_analysis_db.records import has_real_decompiled
from helpers.ipc_audit_common import (
    build_group_callgraph,
    discover_ipc_entry_points,
    extract_service_invariants,
    preload_code,
    subdivide_large_group,
)


# Callgraph node classification, callgraph building, code preloading, and
# entry-point discovery use shared helpers from helpers.ipc_audit_common
# and helpers.callgraph_classify (imported transitively).


def _group_rpc_methods(
    db_path: str, rpc_entries: list[dict]
) -> dict[str, list[dict]]:
    """Group RPC methods by inferred authentication level using depth-4 analysis."""
    from _security_analysis import analyze_method_security_deep, infer_auth_level

    groups: dict[str, list[dict]] = {}
    for ep in rpc_entries:
        fname = ep.get("function_name", "")
        fid = ep.get("function_id")

        identifier = fid if fid is not None else fname
        security = analyze_method_security_deep(db_path, identifier, max_depth=4)
        auth_level = infer_auth_level(security)

        method_info = {
            "function_name": fname,
            "function_id": fid,
            "opnum": ep.get("rpc_opnum"),
            "security": security,
        }
        groups.setdefault(auth_level, []).append(method_info)

    return groups


def _load_groups_from_threat_model(
    threat_model_path: str,
    rpc_entries: list[dict],
) -> dict[str, list[dict]]:
    """Load pre-computed auth-level groups from a threat model JSON file."""
    data = json.loads(Path(threat_model_path).read_text(encoding="utf-8"))
    if "stdout" in data and isinstance(data["stdout"], dict):
        data = data["stdout"]

    analyzed = data.get("analyzed_methods", [])

    entry_map: dict[str, dict] = {}
    for ep in rpc_entries:
        entry_map[ep.get("function_name", "")] = ep

    groups: dict[str, list[dict]] = {}
    for method in analyzed:
        fname = method.get("function_name", "")
        reachability = method.get("reachability", "unknown")
        auth_level = method.get("auth_level", "unknown")
        group_key = f"{reachability}_{auth_level}"

        ep = entry_map.get(fname, {})
        method_info = {
            "function_name": fname,
            "function_id": method.get("function_id") or ep.get("function_id"),
            "opnum": method.get("opnum") or ep.get("rpc_opnum"),
            "reachability": reachability,
            "security": method.get("security", {}),
        }
        groups.setdefault(group_key, []).append(method_info)

    final_groups: dict[str, list[dict]] = {}
    for gk, methods in groups.items():
        final_groups.update(subdivide_large_group(gk, methods, "rpc"))
    return final_groups


# ---------------------------------------------------------------------------
# Main context preparation
# ---------------------------------------------------------------------------

def prepare_rpc_audit_context(
    db_path: str,
    max_depth: int = 4,
    with_code: bool = False,
    function_name: str | None = None,
    threat_model_path: str | None = None,
) -> dict[str, Any]:
    """Prepare per-group callgraph context for RPC security auditing.

    When function_name is provided, only that method is analyzed (single-method
    group).  Otherwise all RPC methods are discovered and grouped by auth level.
    """
    status_message("Discovering RPC methods...")
    rpc_entries = discover_ipc_entry_points(db_path, entry_type_filter="RPC")

    if not rpc_entries:
        emit_error("No RPC handler entry points found", ErrorCode.NO_DATA)

    if function_name:
        matched = [ep for ep in rpc_entries if ep.get("function_name") == function_name]
        if not matched:
            matched = [ep for ep in rpc_entries if function_name.lower() in ep.get("function_name", "").lower()]
        if not matched:
            emit_error(f"RPC method '{function_name}' not found among {len(rpc_entries)} handlers", ErrorCode.NOT_FOUND)
        rpc_entries = matched
        status_message(f"Single-function mode: analyzing {rpc_entries[0]['function_name']}")

    if threat_model_path:
        status_message("Using pre-computed groups from threat model (skipping depth-4 re-analysis)...")
        method_groups = _load_groups_from_threat_model(threat_model_path, rpc_entries)
    else:
        status_message(f"Found {len(rpc_entries)} RPC methods, analyzing security patterns (depth 4)...")
        method_groups = _group_rpc_methods(db_path, rpc_entries)

    metadata = {}
    with db_error_handler(db_path, "loading module metadata"):
        with open_individual_analysis_db(db_path) as db:
            fi = db.get_file_info()
            if fi:
                metadata = {"file_name": fi.file_name or "", "file_description": fi.file_description or ""}

    target_module = metadata.get("file_name", "")

    status_message("Extracting service invariants...")
    invariants = extract_service_invariants(db_path, target_module)

    status_message("Loading function index...")
    try:
        func_index = load_function_index_for_db(db_path)
    except Exception:
        status_message("  Warning: could not load function index -- classification may be degraded")
        func_index = None

    status_message("Building cross-module callgraph...")

    group_contexts: dict[str, dict] = {}
    with open_scoped_cross_module_graph(db_path, target_module) as graph:
        for auth_level, methods in method_groups.items():
            method_names = [m["function_name"] for m in methods]
            status_message(
                f"  Building callgraph for [{auth_level}] group "
                f"({len(method_names)} methods)..."
            )

            callgraph = build_group_callgraph(
                graph, target_module, method_names, max_depth, func_index,
            )

            preloaded_code = {}
            if with_code:
                status_message(f"  Preloading code for [{auth_level}] MUST_READ depth 0+1...")
                preloaded_code = preload_code(db_path, callgraph)

            if with_code and threat_model_path:
                try:
                    tm_data = json.loads(Path(threat_model_path).read_text(encoding="utf-8"))
                    if "stdout" in tm_data and isinstance(tm_data["stdout"], dict):
                        tm_data = tm_data["stdout"]
                    for cb in tm_data.get("security_callbacks", []):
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

            has_unknown = any(
                m.get("reachability") == "unknown" for m in methods
            )
            group_contexts[auth_level] = {
                "auth_level": auth_level,
                "methods": methods,
                "method_count": len(methods),
                "has_unknown_reachability": has_unknown,
                "callgraph": callgraph,
                "traversal_plan": callgraph.get("traversal_plan", {}),
                "preloaded_code": preloaded_code if preloaded_code else None,
            }

    total_must_read = sum(
        ctx["callgraph"]["stats"]["must_read"]
        for ctx in group_contexts.values()
    )

    result = {
        "status": "ok",
        "module": target_module,
        "db_path": db_path,
        "max_depth": max_depth,
        "total_rpc_methods": len(rpc_entries),
        "group_count": len(group_contexts),
        "groups": group_contexts,
        "service_invariants": invariants,
        "_summary": {
            "module": target_module,
            "total_rpc_methods": len(rpc_entries),
            "group_count": len(group_contexts),
            "groups": {
                level: {
                    "method_count": ctx["method_count"],
                    "must_read": ctx["callgraph"]["stats"]["must_read"],
                    "total_nodes": ctx["callgraph"]["stats"]["total_nodes"],
                }
                for level, ctx in group_contexts.items()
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
        description="Prepare per-group callgraph context for RPC security auditing"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument("--function", dest="function_name",
                        help="Audit a specific RPC method (creates single-method group)")
    parser.add_argument("--depth", type=int, default=4, help="Max callgraph depth (default: 4)")
    parser.add_argument("--with-code", action="store_true",
                        help="Preload code for depth 0+1 MUST_READ functions")
    parser.add_argument("--json", action="store_true", help="JSON output mode")
    parser.add_argument("--threat-model-path",
                        help="Path to pre-computed threat model JSON (skips depth-4 re-analysis)")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    result = prepare_rpc_audit_context(
        db_path,
        max_depth=args.depth,
        with_code=args.with_code,
        function_name=args.function_name,
        threat_model_path=args.threat_model_path,
    )

    if args.json:
        emit_json(result)
    else:
        print(f"=== RPC Audit Context: {result['module']} ===")
        print(f"  Total RPC methods: {result['total_rpc_methods']}")
        print(f"  Auth-level groups: {result['group_count']}")
        print(f"  Max depth:         {result['max_depth']}")
        print()
        for level, ctx in result.get("groups", {}).items():
            stats = ctx["callgraph"]["stats"]
            print(f"  [{level}] {ctx['method_count']} methods"
                  f" | {stats['must_read']} MUST_READ"
                  f" | {stats['total_nodes']} total nodes")
            for m in ctx["methods"]:
                print(f"    - {m['function_name']} (opnum {m.get('opnum', '?')})")


if __name__ == "__main__":
    main()
