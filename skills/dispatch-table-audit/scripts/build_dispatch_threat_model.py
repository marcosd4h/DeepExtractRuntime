"""Build a dispatch table threat model for AI-driven security auditing.

Discovers internal function-pointer dispatch tables, traces reachability from
external entry points to each table's dispatcher, collects co-indexed table
sets, and extracts dispatcher decompiled code.  All semantic interpretation
is left to the AI scanner -- this script produces raw structural data only.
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
    WORKSPACE_ROOT,
    CrossModuleGraph,
    db_error_handler,
    emit_error,
    emit_json,
    ErrorCode,
    complete_step,
    open_individual_analysis_db,
    open_scoped_cross_module_graph,
    parse_json_safe,
    resolve_db_path,
    resolve_tracking_db,
    safe_parse_args,
    status_message,
)
from helpers.dispatch_table_discovery import discover_dispatch_tables
from helpers.individual_analysis_db.records import has_real_decompiled
from helpers.script_runner import run_skill_script


# ---------------------------------------------------------------------------
# Entry point discovery for reachability
# ---------------------------------------------------------------------------

def _discover_entry_points(db_path: str) -> list[dict]:
    """Run discover_entrypoints.py and return the entry point list."""
    result = run_skill_script(
        "map-attack-surface",
        "discover_entrypoints.py",
        [db_path, "--json"],
        timeout=60,
        json_output=True,
    )
    if not result.get("success"):
        return []
    json_data = result.get("json_data", {})
    if isinstance(json_data, dict):
        return json_data.get("entrypoints", [])
    return []


# ---------------------------------------------------------------------------
# Reachability tracing
# ---------------------------------------------------------------------------

def _trace_reachability(
    db_path: str,
    dispatcher_names: list[str],
    module_name: str,
    entry_points: list[dict],
) -> dict[str, Any]:
    """Trace which external entry points can reach each dispatcher.

    Returns mapping: dispatcher_name -> {reachable_from: [{name, type, hops}]}
    """
    if not dispatcher_names or not entry_points:
        return {}

    graph = open_scoped_cross_module_graph(db_path, module_name)
    reachability: dict[str, Any] = {}

    ep_names = {ep.get("function_name", ""): ep for ep in entry_points}

    for dispatcher in dispatcher_names:
        status_message(f"Tracing reachability to dispatcher: {dispatcher}")
        reachable = graph.reachable_from(module_name, dispatcher, max_depth=8)

        chains: list[dict] = []
        target_module_funcs = reachable.get(module_name, {})

        for ep_name, ep_info in ep_names.items():
            if ep_name in target_module_funcs:
                hops = target_module_funcs[ep_name]
                chains.append({
                    "entry_point": ep_name,
                    "entry_type": ep_info.get("entry_type", ""),
                    "hops": hops,
                })

        for ep_name, ep_info in ep_names.items():
            if ep_name == dispatcher:
                chains.append({
                    "entry_point": ep_name,
                    "entry_type": ep_info.get("entry_type", ""),
                    "hops": 0,
                })

        reverse_reach = graph.reachable_from(
            module_name, dispatcher, max_depth=8
        )
        module_reach = reverse_reach.get(module_name, {})
        for ep_name, ep_info in ep_names.items():
            if ep_name in module_reach and not any(
                c["entry_point"] == ep_name for c in chains
            ):
                chains.append({
                    "entry_point": ep_name,
                    "entry_type": ep_info.get("entry_type", ""),
                    "hops": module_reach[ep_name],
                })

        reachability[dispatcher] = {
            "reachable_from": sorted(chains, key=lambda c: c["hops"]),
            "reachable_entry_count": len(chains),
        }

    graph.close()
    return reachability


# ---------------------------------------------------------------------------
# Dispatcher code extraction
# ---------------------------------------------------------------------------

def _extract_dispatcher_code(
    tables: list[dict],
) -> dict[str, dict]:
    """Extract decompiled code from dispatch site data (already loaded)."""
    dispatcher_code: dict[str, dict] = {}

    for table in tables:
        for site in table.get("dispatch_sites", []):
            name = site.get("function_name", "")
            if name and name not in dispatcher_code:
                raw_dec = site.get("decompiled_code")
                dispatcher_code[name] = {
                    "function_name": name,
                    "function_id": site.get("function_id"),
                    "decompiled_code": raw_dec if has_real_decompiled(raw_dec) else None,
                    "outbound_xrefs": site.get("outbound_xrefs", []),
                }

    return dispatcher_code


# ---------------------------------------------------------------------------
# Main logic
# ---------------------------------------------------------------------------

def build_dispatch_threat_model(db_path: str) -> dict[str, Any]:
    """Build the dispatch table threat model."""
    status_message("Discovering dispatch tables...")
    with db_error_handler(db_path, "discovering dispatch tables"):
        discovery_result = discover_dispatch_tables(db_path)

    tables = discovery_result.get("dispatch_tables", [])
    module_name = discovery_result.get("module", "")

    if not tables:
        return {
            "status": "ok",
            "module": module_name,
            "tables": [],
            "reachability": {},
            "co_indexed_sets": [],
            "_summary": {
                "module": module_name,
                "table_count": 0,
                "tables_with_dispatchers": 0,
                "reachable_tables": 0,
                "co_indexed_set_count": 0,
            },
        }

    dispatcher_names: list[str] = []
    for table in tables:
        for site in table.get("dispatch_sites", []):
            name = site.get("function_name", "")
            if name and name not in dispatcher_names:
                dispatcher_names.append(name)

    status_message("Discovering entry points for reachability analysis...")
    entry_points = _discover_entry_points(db_path)

    status_message(f"Tracing reachability for {len(dispatcher_names)} dispatchers...")
    reachability = _trace_reachability(
        db_path, dispatcher_names, module_name, entry_points
    )

    co_indexed_sets: list[list[str]] = []
    seen_sets: set[frozenset[str]] = set()
    for table in tables:
        co_tables = table.get("co_indexed_tables", [])
        if co_tables:
            full_set = frozenset([table["address"]] + co_tables)
            if full_set not in seen_sets:
                seen_sets.add(full_set)
                co_indexed_sets.append(sorted(full_set))

    dispatcher_code = _extract_dispatcher_code(tables)

    tables_with_dispatchers = sum(
        1 for t in tables if t.get("dispatch_sites")
    )
    reachable_tables = sum(
        1 for t in tables
        if any(
            reachability.get(site.get("function_name", ""), {}).get(
                "reachable_entry_count", 0
            ) > 0
            for site in t.get("dispatch_sites", [])
        )
    )

    result: dict[str, Any] = {
        "status": "ok",
        "module": module_name,
        "tables": tables,
        "reachability": reachability,
        "dispatcher_code": dispatcher_code,
        "co_indexed_sets": co_indexed_sets,
        "entry_points_checked": len(entry_points),
        "_summary": {
            "module": module_name,
            "table_count": len(tables),
            "total_handler_slots": sum(
                t.get("slot_count", 0) for t in tables
            ),
            "tables_with_dispatchers": tables_with_dispatchers,
            "reachable_tables": reachable_tables,
            "dispatcher_count": len(dispatcher_names),
            "co_indexed_set_count": len(co_indexed_sets),
            "entry_points_checked": len(entry_points),
        },
    }
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build a dispatch table threat model for AI security auditing"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument("--json", action="store_true", help="JSON output mode")
    parser.add_argument("--workspace-dir", dest="workspace_dir", default=None,
                        help="Workspace run directory for handoff")
    parser.add_argument("--workspace-step", dest="workspace_step", default=None,
                        help="Step name within the workspace run")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    result = build_dispatch_threat_model(db_path)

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
        print(f"=== Dispatch Table Threat Model: {summary.get('module', '')} ===")
        print(f"  Tables discovered:       {summary.get('table_count', 0)}")
        print(f"  Total handler slots:     {summary.get('total_handler_slots', 0)}")
        print(f"  Tables with dispatchers: {summary.get('tables_with_dispatchers', 0)}")
        print(f"  Externally reachable:    {summary.get('reachable_tables', 0)}")
        print(f"  Co-indexed sets:         {summary.get('co_indexed_set_count', 0)}")
        print(f"  Entry points checked:    {summary.get('entry_points_checked', 0)}")
        print()
        for table in result.get("tables", [])[:10]:
            name = table.get("name") or table.get("address", "?")
            slots = table.get("slot_count", 0)
            sites = len(table.get("dispatch_sites", []))
            print(f"  [{name}] {slots} slots, {sites} dispatcher(s)")


if __name__ == "__main__":
    main()
