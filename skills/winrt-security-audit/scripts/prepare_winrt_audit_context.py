"""Prepare per-group callgraph context for AI-driven WinRT security auditing.

Discovers all WinRT handler methods, groups them by trust boundary level using
code-level security pattern analysis combined with WinRT index server metadata,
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
    infer_trust_boundary_level,
)
from helpers.individual_analysis_db.records import has_real_decompiled
from helpers.ipc_audit_common import (
    build_group_callgraph,
    discover_ipc_entry_points,
    extract_service_invariants,
    preload_code,
    subdivide_large_group,
)


def _group_winrt_methods(
    db_path: str,
    winrt_entries: list[dict],
    module_name: str,
) -> dict[str, list[dict]]:
    """Group WinRT methods by inferred trust boundary using depth-4 analysis.

    Loads WinRT server metadata from the WinRT index to determine each server's
    trust level, activation type, and risk tier.  Combines this with code-level
    security analysis to produce a trust boundary level per method.
    """
    from helpers.winrt_index import get_winrt_index

    idx = get_winrt_index()
    servers = idx.get_servers_for_module(module_name)

    if not servers:
        status_message(f"  No WinRT servers found in index for {module_name} -- using default trust boundary")

    server_map: dict[str, Any] = {}
    for srv in servers:
        for m in srv.methods_flat:
            server_map[m.name] = srv
            server_map[m.short_name] = srv

    groups: dict[str, list[dict]] = {}
    for ep in winrt_entries:
        fname = ep.get("function_name", "")
        fid = ep.get("function_id")

        identifier = fid if fid is not None else fname
        security = analyze_method_security_deep(db_path, identifier, max_depth=4)

        short_name = fname.rsplit("::", 1)[-1] if "::" in fname else fname
        srv = server_map.get(fname) or server_map.get(short_name)

        if srv is not None:
            server_metadata = {
                "trust_level": srv.trust_level,
                "runs_as_system": srv.runs_as_system,
                "is_base_trust": srv.is_base_trust,
                "is_out_of_process": srv.is_out_of_process,
                "best_risk_tier": srv.best_risk_tier,
                "access_contexts": [
                    {"caller_il": ctx.caller_il, "is_privileged_server": ctx.is_privileged_server}
                    for ctx in srv.access_contexts
                ],
            }
        else:
            server_metadata = {
                "trust_level": "",
                "runs_as_system": False,
                "is_base_trust": False,
                "is_out_of_process": False,
                "best_risk_tier": "low",
                "access_contexts": [],
            }

        boundary = infer_trust_boundary_level(security, server_metadata)

        method_info = {
            "function_name": fname,
            "function_id": fid,
            "class_name": srv.name if srv is not None else "",
            "security": security,
            "trust_boundary": boundary,
        }
        groups.setdefault(boundary, []).append(method_info)

    return groups


def _load_groups_from_threat_model(
    threat_model_path: str,
    winrt_entries: list[dict],
) -> dict[str, list[dict]]:
    """Load pre-computed trust-boundary groups from a threat model JSON file."""
    data = json.loads(Path(threat_model_path).read_text(encoding="utf-8"))
    if "stdout" in data and isinstance(data["stdout"], dict):
        data = data["stdout"]

    analyzed = data.get("analyzed_methods", [])

    entry_map: dict[str, dict] = {}
    for ep in winrt_entries:
        entry_map[ep.get("function_name", "")] = ep

    groups: dict[str, list[dict]] = {}
    for method in analyzed:
        fname = method.get("function_name", "")
        boundary = method.get("trust_boundary", "unknown")

        ep = entry_map.get(fname, {})
        method_info = {
            "function_name": fname,
            "function_id": method.get("function_id") or ep.get("function_id"),
            "class_name": method.get("class_name", ""),
            "security": method.get("security", {}),
            "trust_boundary": boundary,
        }
        groups.setdefault(boundary, []).append(method_info)

    final_groups: dict[str, list[dict]] = {}
    for gk, methods in groups.items():
        final_groups.update(subdivide_large_group(gk, methods, "winrt"))
    return final_groups


# ---------------------------------------------------------------------------
# Main context preparation
# ---------------------------------------------------------------------------

def prepare_winrt_audit_context(
    db_path: str,
    max_depth: int = 4,
    with_code: bool = False,
    function_name: str | None = None,
    threat_model_path: str | None = None,
) -> dict[str, Any]:
    """Prepare per-group callgraph context for WinRT security auditing.

    When function_name is provided, only that method is analyzed (single-method
    group).  Otherwise all WinRT methods are discovered and grouped by trust
    boundary level.
    """
    status_message("Discovering WinRT methods...")
    winrt_entries = discover_ipc_entry_points(db_path, entry_type_filter="WINRT")

    if not winrt_entries:
        emit_error("No WinRT handler entry points found", ErrorCode.NO_DATA)

    if function_name:
        matched = [ep for ep in winrt_entries if ep.get("function_name") == function_name]
        if not matched:
            matched = [
                ep for ep in winrt_entries
                if function_name.lower() in ep.get("function_name", "").lower()
            ]
        if not matched:
            emit_error(
                f"WinRT method '{function_name}' not found among {len(winrt_entries)} handlers",
                ErrorCode.NOT_FOUND,
            )
        winrt_entries = matched
        status_message(f"Single-function mode: analyzing {winrt_entries[0]['function_name']}")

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
        method_groups = _load_groups_from_threat_model(threat_model_path, winrt_entries)
    else:
        status_message(f"Found {len(winrt_entries)} WinRT methods, analyzing security patterns (depth 4)...")
        method_groups = _group_winrt_methods(db_path, winrt_entries, target_module)

    status_message("Loading function index...")
    try:
        func_index = load_function_index_for_db(db_path)
    except Exception:
        status_message("  Warning: could not load function index -- classification may be degraded")
        func_index = None

    status_message("Building cross-module callgraph...")

    group_contexts: dict[str, dict] = {}
    with open_scoped_cross_module_graph(db_path, target_module) as graph:
        for boundary, methods in method_groups.items():
            method_names = [m["function_name"] for m in methods]
            status_message(
                f"  Building callgraph for [{boundary}] group "
                f"({len(method_names)} methods)..."
            )

            callgraph = build_group_callgraph(
                graph, target_module, method_names, max_depth, func_index,
            )

            preloaded_code = {}
            if with_code:
                status_message(f"  Preloading code for [{boundary}] MUST_READ depth 0+1...")
                preloaded_code = preload_code(db_path, callgraph)

            if with_code and threat_model_path:
                try:
                    tm_data = json.loads(Path(threat_model_path).read_text(encoding="utf-8"))
                    if "stdout" in tm_data and isinstance(tm_data["stdout"], dict):
                        tm_data = tm_data["stdout"]
                    for af in tm_data.get("activation_filters", []):
                        af_code = af.get("decompiled_code", "")
                        if has_real_decompiled(af_code) and target_module:
                            key = f"{target_module}::{af['function_name']}"
                            if key not in preloaded_code:
                                preloaded_code[key] = {
                                    "function_name": af["function_name"],
                                    "function_id": af.get("function_id"),
                                    "decompiled_code": af_code,
                                    "assembly_code": "",
                                    "function_signature": af.get("function_signature", ""),
                                    "function_signature_extended": af.get("function_signature", ""),
                                    "string_literals": [],
                                    "outbound_xrefs": af.get("outbound_xrefs", []),
                                    "inbound_xrefs": [],
                                }
                except Exception:
                    pass

            group_contexts[boundary] = {
                "trust_boundary": boundary,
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
        "total_winrt_methods": len(winrt_entries),
        "group_count": len(group_contexts),
        "groups": group_contexts,
        "service_invariants": invariants,
        "_summary": {
            "module": target_module,
            "total_winrt_methods": len(winrt_entries),
            "group_count": len(group_contexts),
            "groups": {
                boundary: {
                    "method_count": ctx["method_count"],
                    "must_read": ctx["callgraph"]["stats"]["must_read"],
                    "total_nodes": ctx["callgraph"]["stats"]["total_nodes"],
                }
                for boundary, ctx in group_contexts.items()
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
        description="Prepare per-group callgraph context for WinRT security auditing"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument(
        "--function", dest="function_name",
        help="Audit a specific WinRT method (creates single-method group)",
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
    result = prepare_winrt_audit_context(
        db_path,
        max_depth=args.depth,
        with_code=args.with_code,
        function_name=args.function_name,
        threat_model_path=args.threat_model_path,
    )

    if args.json:
        emit_json(result)
    else:
        print(f"=== WinRT Audit Context: {result['module']} ===")
        print(f"  Total WinRT methods: {result['total_winrt_methods']}")
        print(f"  Trust-boundary groups: {result['group_count']}")
        print(f"  Max depth:             {result['max_depth']}")
        print()
        for boundary, ctx in result.get("groups", {}).items():
            stats = ctx["callgraph"]["stats"]
            print(f"  [{boundary}] {ctx['method_count']} methods"
                  f" | {stats['must_read']} MUST_READ"
                  f" | {stats['total_nodes']} total nodes")
            for m in ctx["methods"]:
                print(f"    - {m['function_name']}")


if __name__ == "__main__":
    main()
