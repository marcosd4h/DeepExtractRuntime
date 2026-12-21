"""Prepare per-table callgraph context for AI-driven dispatch table auditing.

Reads the threat model output from build_dispatch_threat_model.py, groups
handler functions by dispatch table, and builds a separate callgraph context
for each table.  Each table context contains the forward call tree, traversal
plan, synthetic dispatch edges (dispatcher → handler), coverage requirements,
and optionally preloaded code for depth 0+1 MUST_READ functions.

IPC edges (RPC/COM/WinRT) are NOT injected into the BFS -- they would pull
in every lateral handler and bloat the graph.  The synthetic dispatch edges
represent the table-based indirect call relationship only.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))

from _common import (
    CrossModuleGraph,
    ErrorCode,
    complete_step,
    db_error_handler,
    emit_error,
    emit_json,
    is_library_function,
    load_function_index_for_db,
    open_individual_analysis_db,
    open_scoped_cross_module_graph,
    resolve_db_path,
    resolve_tracking_db,
    safe_parse_args,
    status_message,
)
from helpers.batch_operations import batch_extract_function_data
from helpers.callgraph_classify import classify_callgraph_node
from helpers.dispatch_table_discovery import discover_dispatch_tables
from helpers.individual_analysis_db.records import has_real_decompiled


# ---------------------------------------------------------------------------
# Threat model loading
# ---------------------------------------------------------------------------

def _load_threat_model(threat_model_path: str) -> dict[str, Any]:
    """Load and unwrap the threat model JSON (handles workspace envelope)."""
    raw = json.loads(Path(threat_model_path).read_text(encoding="utf-8"))
    if "stdout" in raw and isinstance(raw["stdout"], dict):
        raw = raw["stdout"]
    return raw


def _extract_tables_from_threat_model(
    threat_model: dict[str, Any],
    table_filter: str | None = None,
) -> list[dict[str, Any]]:
    """Extract dispatch table records, optionally filtering by name/address."""
    tables = threat_model.get("tables", [])
    if not tables:
        return []

    if table_filter:
        filtered = [
            t for t in tables
            if table_filter.lower() in (t.get("name") or t.get("address", "")).lower()
        ]
        if filtered:
            return filtered
        filtered = [
            t for t in tables
            if table_filter.lower() in t.get("address", "").lower()
        ]
        return filtered if filtered else tables

    return tables


def _get_handler_names_for_table(table: dict[str, Any]) -> list[str]:
    """Extract handler function names from a table's slot entries."""
    handlers: list[str] = []
    for slot in table.get("slots", []):
        name = slot.get("function_name") or slot.get("handler_name", "")
        if name and name not in handlers:
            handlers.append(name)
    if not handlers:
        for handler in table.get("handlers", []):
            name = handler.get("function_name", "")
            if name and name not in handlers:
                handlers.append(name)
    return handlers


def _get_dispatcher_names_for_table(table: dict[str, Any]) -> list[str]:
    """Extract dispatcher function names for a table."""
    dispatchers: list[str] = []
    for site in table.get("dispatch_sites", []):
        name = site.get("function_name", "")
        if name and name not in dispatchers:
            dispatchers.append(name)
    return dispatchers


# ---------------------------------------------------------------------------
# Callgraph building with synthetic dispatch edges
# ---------------------------------------------------------------------------

def _build_table_callgraph(
    graph: CrossModuleGraph,
    target_module: str,
    handler_names: list[str],
    dispatcher_names: list[str],
    max_depth: int,
    func_index: dict | None,
) -> dict[str, Any]:
    """Build a callgraph for one table's handlers with synthetic dispatch edges.

    The callgraph is rooted at handler functions.  Synthetic edges from
    dispatcher → handler are added to represent the indirect call through
    the dispatch table (edge_type: "dispatch_table").
    """
    all_nodes: dict[str, dict] = {}
    all_edges: list[dict] = []
    edge_set: set[tuple[str, str]] = set()

    root_names = list(set(handler_names + dispatcher_names))

    for func_name in root_names:
        try:
            reachable = graph.reachable_from(
                target_module, func_name, max_depth=max_depth
            )
        except Exception:
            continue

        for mod, funcs in reachable.items():
            for func, depth in funcs.items():
                node_key = f"{mod}::{func}"
                if node_key not in all_nodes:
                    category = classify_callgraph_node(
                        mod, func, func_index, target_module
                    )
                    all_nodes[node_key] = {
                        "module": mod,
                        "function": func,
                        "depth": depth,
                        "category": category,
                        "is_entry_point": func in handler_names,
                        "is_dispatcher": func in dispatcher_names,
                    }
                else:
                    if depth < all_nodes[node_key]["depth"]:
                        all_nodes[node_key]["depth"] = depth

    for node_key, node_info in all_nodes.items():
        mod = node_info["module"]
        func = node_info["function"]
        mod_graph = graph.get_module_graph(mod)
        if mod_graph is None:
            continue
        if func in mod_graph.outbound:
            for callee in mod_graph.outbound[func]:
                callee_key = f"{mod}::{callee}"
                if callee_key in all_nodes:
                    edge = (node_key, callee_key)
                    if edge not in edge_set:
                        edge_set.add(edge)
                        all_edges.append({
                            "from": node_key,
                            "to": callee_key,
                            "edge_type": "call",
                        })

    for dispatcher in dispatcher_names:
        dispatcher_key = f"{target_module}::{dispatcher}"
        if dispatcher_key not in all_nodes:
            all_nodes[dispatcher_key] = {
                "module": target_module,
                "function": dispatcher,
                "depth": 0,
                "category": "MUST_READ",
                "is_entry_point": False,
                "is_dispatcher": True,
            }
        for handler in handler_names:
            handler_key = f"{target_module}::{handler}"
            if handler_key in all_nodes:
                edge = (dispatcher_key, handler_key)
                if edge not in edge_set:
                    edge_set.add(edge)
                    all_edges.append({
                        "from": dispatcher_key,
                        "to": handler_key,
                        "edge_type": "dispatch_table",
                    })

    by_depth: dict[str, list[dict]] = defaultdict(list)
    must_read_count = 0
    for node_key, info in all_nodes.items():
        depth_str = str(info["depth"])
        entry = {
            "node": node_key,
            "function": info["function"],
            "module": info["module"],
            "category": info["category"],
        }
        by_depth[depth_str].append(entry)
        if info["category"] == "MUST_READ":
            must_read_count += 1

    must_read_by_depth: dict[str, int] = {}
    for depth_str, entries in by_depth.items():
        count = sum(1 for e in entries if e["category"] == "MUST_READ")
        if count > 0:
            must_read_by_depth[depth_str] = count

    must_read_functions = [
        {"function": info["function"], "module": info["module"], "depth": info["depth"]}
        for info in all_nodes.values()
        if info["category"] == "MUST_READ"
    ]

    traversal_plan = {
        "by_depth": dict(sorted(by_depth.items(), key=lambda x: int(x[0]))),
        "counts": {
            "must_read": must_read_count,
            "known_api": sum(1 for n in all_nodes.values() if n["category"] == "KNOWN_API"),
            "telemetry": sum(1 for n in all_nodes.values() if n["category"] == "TELEMETRY"),
            "library": sum(1 for n in all_nodes.values() if n["category"] == "LIBRARY"),
            "total": len(all_nodes),
        },
        "must_read_by_depth": dict(sorted(must_read_by_depth.items(), key=lambda x: int(x[0]))),
        "must_read_functions": must_read_functions,
    }

    dispatch_edge_count = sum(1 for e in all_edges if e["edge_type"] == "dispatch_table")

    return {
        "nodes": all_nodes,
        "edges": all_edges,
        "traversal_plan": traversal_plan,
        "stats": {
            "total_nodes": len(all_nodes),
            "total_edges": len(all_edges),
            "dispatch_edges": dispatch_edge_count,
            "call_edges": len(all_edges) - dispatch_edge_count,
            "must_read": must_read_count,
            "must_read_function_names": sorted(
                {f["function"] for f in must_read_functions}
            ),
            "entry_points": len(handler_names),
            "dispatchers": len(dispatcher_names),
        },
    }


# ---------------------------------------------------------------------------
# Code preloading for depth 0+1 MUST_READ
# ---------------------------------------------------------------------------

def _preload_code(
    db_path: str,
    traversal_plan: dict,
    target_module: str,
) -> dict[str, dict]:
    """Batch-extract code for MUST_READ functions at depth 0 and 1."""
    func_names: list[str] = []
    for depth_str in ("0", "1"):
        for entry in traversal_plan.get("by_depth", {}).get(depth_str, []):
            if entry["category"] == "MUST_READ":
                func_names.append(entry["function"])

    if not func_names:
        return {}

    status_message(f"Pre-loading code for {len(func_names)} depth 0+1 MUST_READ functions...")

    with open_individual_analysis_db(db_path) as db:
        name_to_ids: dict[str, int] = {}
        for name in func_names:
            matches = db.get_function_by_name(name)
            if matches:
                name_to_ids[name] = matches[0].function_id

        ids = list(name_to_ids.values())
        if not ids:
            return {}

        raw = batch_extract_function_data(db, ids)

    result: dict[str, dict] = {}
    for name, fid in name_to_ids.items():
        data = raw.get(fid)
        if data:
            if not has_real_decompiled(data.get("decompiled_code")):
                data = {**data, "decompiled_code": None, "has_decompiled": False}
            node_key = f"{target_module}::{name}"
            result[node_key] = data

    return result


# ---------------------------------------------------------------------------
# Coverage requirements
# ---------------------------------------------------------------------------

def _build_coverage_requirements(
    tables: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Build per-table coverage requirement structures.

    Each table gets a list of slots that must appear in findings or false_leads
    for the audit to be considered complete.
    """
    requirements: dict[str, dict[str, Any]] = {}

    for table in tables:
        table_id = table.get("name") or table.get("address", "unknown")
        handlers = _get_handler_names_for_table(table)
        slot_count = table.get("slot_count", len(handlers))

        slot_list: list[dict[str, Any]] = []
        for idx, handler in enumerate(handlers):
            slot_list.append({
                "slot_index": idx,
                "handler_name": handler,
                "required": True,
            })

        requirements[table_id] = {
            "table_id": table_id,
            "table_address": table.get("address", ""),
            "slot_count": slot_count,
            "populated_slots": len(handlers),
            "required_slots": slot_list,
        }

    return requirements


# ---------------------------------------------------------------------------
# Main context preparation
# ---------------------------------------------------------------------------

def prepare_dispatch_audit_context(
    db_path: str,
    threat_model_path: str | None = None,
    max_depth: int = 5,
    with_code: bool = False,
    table_filter: str | None = None,
    from_function: str | None = None,
) -> dict[str, Any]:
    """Prepare per-table callgraph context for dispatch table auditing.

    Reads the threat model (or discovers tables from a dispatcher function),
    groups handlers by table, builds callgraphs with synthetic dispatch edges,
    and optionally preloads depth 0+1 code.
    """
    if from_function:
        status_message(f"Discovering dispatch tables from function {from_function}...")
        with db_error_handler(db_path, "discovering dispatch tables"):
            discovery = discover_dispatch_tables(
                db_path,
                seeds=[from_function],
                include_diagnostics=False,
            )
        threat_model = {
            "status": "ok",
            "module": discovery.get("module", ""),
            "tables": discovery.get("dispatch_tables", []),
            "co_indexed_sets": [],
            "dispatcher_code": {},
            "source": {
                "mode": "from_function",
                "function": from_function,
            },
        }
    else:
        if not threat_model_path:
            emit_error(
                "Either --threat-model-path or --from-function is required",
                ErrorCode.INVALID_ARGS,
            )
        status_message("Loading threat model...")
        threat_model = _load_threat_model(threat_model_path)

    tables = _extract_tables_from_threat_model(threat_model, table_filter)
    if not tables:
        emit_error(
            "No dispatch tables found in threat model"
            + (f" matching filter '{table_filter}'" if table_filter else ""),
            ErrorCode.NO_DATA,
        )

    module_name = threat_model.get("module", "")
    if not module_name:
        with db_error_handler(db_path, "loading module metadata"):
            with open_individual_analysis_db(db_path) as db:
                fi = db.get_file_info()
                module_name = fi.file_name if fi else "unknown"

    status_message(f"Preparing context for {len(tables)} tables in {module_name}...")

    status_message("Loading function index...")
    try:
        func_index = load_function_index_for_db(db_path)
    except Exception:
        status_message("  Warning: could not load function index -- classification may be degraded")
        func_index = None

    status_message("Building cross-module callgraph...")

    table_contexts: dict[str, dict] = {}
    with open_scoped_cross_module_graph(db_path, module_name) as graph:
        for table in tables:
            table_id = table.get("name") or table.get("address", "unknown")
            handler_names = _get_handler_names_for_table(table)
            dispatcher_names = _get_dispatcher_names_for_table(table)

            if not handler_names:
                status_message(f"  Skipping [{table_id}]: no handler functions found")
                continue

            status_message(
                f"  Building callgraph for [{table_id}] "
                f"({len(handler_names)} handlers, {len(dispatcher_names)} dispatchers)..."
            )

            callgraph = _build_table_callgraph(
                graph,
                module_name,
                handler_names,
                dispatcher_names,
                max_depth,
                func_index,
            )

            preloaded_code: dict[str, dict] = {}
            if with_code:
                status_message(f"  Preloading code for [{table_id}] MUST_READ depth 0+1...")
                preloaded_code = _preload_code(
                    db_path, callgraph["traversal_plan"], module_name
                )

            table_contexts[table_id] = {
                "table_id": table_id,
                "table_address": table.get("address", ""),
                "table_segment": table.get("segment", ""),
                "slot_count": table.get("slot_count", len(handler_names)),
                "handlers": handler_names,
                "dispatchers": dispatcher_names,
                "co_indexed_tables": table.get("co_indexed_tables", []),
                "callgraph": callgraph,
                "traversal_plan": callgraph.get("traversal_plan", {}),
                "preloaded_code": preloaded_code if preloaded_code else None,
            }

    coverage_requirements = _build_coverage_requirements(tables)

    co_indexed_sets = threat_model.get("co_indexed_sets", [])

    total_must_read = sum(
        ctx["callgraph"]["stats"]["must_read"]
        for ctx in table_contexts.values()
    )
    total_nodes = sum(
        ctx["callgraph"]["stats"]["total_nodes"]
        for ctx in table_contexts.values()
    )
    total_dispatch_edges = sum(
        ctx["callgraph"]["stats"]["dispatch_edges"]
        for ctx in table_contexts.values()
    )
    total_slots = sum(
        ctx["slot_count"] for ctx in table_contexts.values()
    )

    result: dict[str, Any] = {
        "status": "ok",
        "module": module_name,
        "db_path": db_path,
        "max_depth": max_depth,
        "source": threat_model.get("source", {"mode": "threat_model"}),
        "table_count": len(table_contexts),
        "total_slots": total_slots,
        "tables": table_contexts,
        "coverage_requirements": coverage_requirements,
        "co_indexed_sets": co_indexed_sets,
        "dispatcher_code": threat_model.get("dispatcher_code", {}),
        "_summary": {
            "module": module_name,
            "table_count": len(table_contexts),
            "total_slots": total_slots,
            "tables": {
                tid: {
                    "slot_count": ctx["slot_count"],
                    "handler_count": len(ctx["handlers"]),
                    "dispatcher_count": len(ctx["dispatchers"]),
                    "must_read": ctx["callgraph"]["stats"]["must_read"],
                    "total_nodes": ctx["callgraph"]["stats"]["total_nodes"],
                    "dispatch_edges": ctx["callgraph"]["stats"]["dispatch_edges"],
                }
                for tid, ctx in table_contexts.items()
            },
            "total_must_read": total_must_read,
            "total_nodes": total_nodes,
            "total_dispatch_edges": total_dispatch_edges,
            "co_indexed_set_count": len(co_indexed_sets),
            "max_depth": max_depth,
        },
    }
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare per-table callgraph context for dispatch table security auditing"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument("--depth", type=int, default=5,
                        help="Max callgraph depth (default: 5)")
    parser.add_argument("--with-code", action="store_true",
                        help="Preload code for depth 0+1 MUST_READ functions")
    parser.add_argument("--json", action="store_true", help="JSON output mode")
    parser.add_argument("--threat-model-path", required=False,
                        help="Path to threat model JSON (output of build_dispatch_threat_model.py)")
    parser.add_argument("--from-function", dest="from_function", default=None,
                        help="Discover tables referenced by this dispatcher and prepare context")
    parser.add_argument("--table", dest="table_filter", default=None,
                        help="Filter to a specific table by name or address")
    parser.add_argument("--workspace-dir", dest="workspace_dir", default=None,
                        help="Workspace run directory for handoff")
    parser.add_argument("--workspace-step", dest="workspace_step", default=None,
                        help="Step name within the workspace run")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    result = prepare_dispatch_audit_context(
        db_path,
        threat_model_path=args.threat_model_path,
        max_depth=args.depth,
        with_code=args.with_code,
        table_filter=args.table_filter,
        from_function=args.from_function,
    )

    if args.workspace_dir and args.workspace_step:
        complete_step(
            args.workspace_dir,
            args.workspace_step,
            result,
            result.get("_summary", {}),
        )

    if args.json:
        emit_json(result)
    else:
        summary = result.get("_summary", {})
        print(f"=== Dispatch Audit Context: {summary.get('module', '')} ===")
        print(f"  Tables:              {summary.get('table_count', 0)}")
        print(f"  Total slots:         {summary.get('total_slots', 0)}")
        print(f"  Total MUST_READ:     {summary.get('total_must_read', 0)}")
        print(f"  Total nodes:         {summary.get('total_nodes', 0)}")
        print(f"  Dispatch edges:      {summary.get('total_dispatch_edges', 0)}")
        print(f"  Co-indexed sets:     {summary.get('co_indexed_set_count', 0)}")
        print(f"  Max depth:           {summary.get('max_depth', 0)}")
        print()
        for tid, tinfo in summary.get("tables", {}).items():
            print(
                f"  [{tid}] {tinfo['slot_count']} slots"
                f" | {tinfo['handler_count']} handlers"
                f" | {tinfo['dispatcher_count']} dispatchers"
                f" | {tinfo['must_read']} MUST_READ"
                f" | {tinfo['total_nodes']} nodes"
                f" | {tinfo['dispatch_edges']} dispatch edges"
            )


if __name__ == "__main__":
    main()
