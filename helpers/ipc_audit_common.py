"""Shared functions for IPC audit threat models and context preparation.

Provides module metadata loading, entry-point discovery, per-group
callgraph construction, and code preloading -- all parameterized so
that RPC and COM (and future WinRT) audit skills share a single
implementation.

Used by IPC audit skill scripts via their ``build_*_threat_model.py``
and ``prepare_*_audit_context.py``.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Optional

from helpers.callgraph_classify import classify_callgraph_node
from helpers.cross_module_graph import CrossModuleGraph
from helpers.errors import db_error_handler
from helpers.individual_analysis_db import open_individual_analysis_db
from helpers.progress import status_message
from helpers.script_runner import run_skill_script


# ---------------------------------------------------------------------------
# Module metadata (shared across all IPC audit types)
# ---------------------------------------------------------------------------

def load_module_metadata(db_path: str) -> dict[str, Any]:
    """Load module identity from the analysis DB."""
    with db_error_handler(db_path, "loading module metadata"):
        with open_individual_analysis_db(db_path) as db:
            fi = db.get_file_info()
            if not fi:
                return {}
            return {
                "file_name": fi.file_name or "",
                "file_path": fi.file_path or "",
                "file_description": fi.file_description or "",
                "company": fi.company_name or "",
                "file_size": fi.file_size_bytes or 0,
            }
    return {}


def load_module_profile(db_path: str, workspace_root: Path) -> dict[str, Any]:
    """Load ``module_profile.json`` if available."""
    db_p = Path(db_path)
    module_name = db_p.stem.rsplit("_", 1)[0] if "_" in db_p.stem else db_p.stem
    profile_path = workspace_root / "extracted_code" / module_name / "module_profile.json"
    if profile_path.is_file():
        try:
            return json.loads(profile_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def load_classification_summary(db_path: str) -> dict[str, Any]:
    """Get aggregate function classification counts via triage_summary."""
    result = run_skill_script(
        "classify-functions",
        "triage_summary.py",
        [db_path, "--app-only", "--json"],
        timeout=60,
        json_output=True,
    )
    if not result.get("success"):
        return {"total_app_functions": 0}
    json_data = result.get("json_data", {})
    if not isinstance(json_data, dict):
        return {"total_app_functions": 0}

    counts = json_data.get("category_counts", json_data.get("counts", {}))
    total = json_data.get("total_functions", json_data.get("total_app_functions", 0))
    return {
        "security_functions": counts.get("security", 0),
        "dispatch_routing_functions": counts.get("dispatch_routing", counts.get("dispatch", 0)),
        "total_app_functions": total,
    }


# ---------------------------------------------------------------------------
# Entry-point discovery
# ---------------------------------------------------------------------------

def discover_ipc_entry_points(
    db_path: str,
    entry_type_filter: Optional[str] = None,
) -> list[dict]:
    """Discover entry points, optionally filtered by type substring.

    Parameters
    ----------
    db_path:
        Path to the individual analysis database.
    entry_type_filter:
        If provided, only return entries whose ``entry_type`` contains
        this substring (e.g. ``"RPC"``, ``"COM"``).
    """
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
    if not isinstance(json_data, dict):
        return []

    all_eps = json_data.get("entrypoints", [])
    if entry_type_filter:
        return [ep for ep in all_eps if entry_type_filter in ep.get("entry_type", "")]
    return all_eps


# ---------------------------------------------------------------------------
# Per-group callgraph construction
# ---------------------------------------------------------------------------

def build_group_callgraph(
    graph: CrossModuleGraph,
    target_module: str,
    method_names: list[str],
    max_depth: int,
    func_index: dict | None,
    classify_node_fn: Optional[Callable[..., str]] = None,
) -> dict[str, Any]:
    """Build a combined callgraph for a group of IPC handler methods.

    Parameters
    ----------
    classify_node_fn:
        Custom node classifier.  Defaults to
        :func:`callgraph_classify.classify_callgraph_node`.
    """
    if classify_node_fn is None:
        classify_node_fn = classify_callgraph_node

    all_nodes: dict[str, dict] = {}
    all_edges: list[dict] = []
    edge_set: set[tuple[str, str]] = set()

    for method_name in method_names:
        try:
            reachable = graph.reachable_from(target_module, method_name, max_depth=max_depth)
        except Exception:
            continue

        for mod, funcs in reachable.items():
            for func, depth in funcs.items():
                node_key = f"{mod}::{func}"
                if node_key not in all_nodes:
                    category = classify_node_fn(mod, func, func_index, target_module)
                    all_nodes[node_key] = {
                        "module": mod,
                        "function": func,
                        "depth": depth,
                        "category": category,
                        "is_entry_point": func in method_names,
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
    must_read_function_names = sorted({e["function"] for e in must_read_functions})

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

    return {
        "nodes": all_nodes,
        "edges": all_edges,
        "traversal_plan": traversal_plan,
        "stats": {
            "total_nodes": len(all_nodes),
            "total_edges": len(all_edges),
            "must_read": must_read_count,
            "must_read_function_names": must_read_function_names,
            "entry_points": len(method_names),
        },
    }


# ---------------------------------------------------------------------------
# Code preloading
# ---------------------------------------------------------------------------

def preload_code(
    db_path: str,
    callgraph: dict,
    max_preload_depth: int = 1,
    module_db_map: dict[str, str] | None = None,
) -> dict[str, dict]:
    """Preload decompiled code for MUST_READ functions at depth 0..max_preload_depth.

    Parameters
    ----------
    module_db_map:
        Optional mapping of ``module_name -> db_path`` for cross-module
        targets.  When provided, MUST_READ nodes from other modules are
        loaded from the correct analysis DB instead of being silently
        skipped or loaded from the wrong DB.  Build this from
        ``CrossModuleGraph``'s ``ModuleResolver.list_modules()``.
    """
    from pathlib import Path as _Path

    preloaded: dict[str, dict] = {}
    by_depth = callgraph.get("traversal_plan", {}).get("by_depth", {})

    primary_module = _Path(db_path).stem.rsplit("_", 1)[0].replace("_", ".") if db_path else ""

    targets = []
    for depth_str in sorted(by_depth.keys(), key=int):
        if int(depth_str) > max_preload_depth:
            break
        for entry in by_depth[depth_str]:
            if entry["category"] == "MUST_READ":
                targets.append(entry)

    for target in targets:
        fname = target["function"]
        target_module = target.get("module", "")
        effective_db = db_path

        if target_module and target_module.lower() != primary_module.lower():
            if module_db_map and target_module.lower() in module_db_map:
                effective_db = module_db_map[target_module.lower()]
            else:
                continue

        result = run_skill_script(
            "decompiled-code-extractor",
            "extract_function_data.py",
            [effective_db, "--function", fname, "--json"],
            timeout=30,
            json_output=True,
        )
        if result.get("success"):
            func_data = result.get("json_data", {})
            node_key = target["node"]
            preloaded[node_key] = {
                "function_name": func_data.get("function_name", fname),
                "function_id": func_data.get("function_id"),
                "decompiled_code": func_data.get("decompiled_code", ""),
                "assembly_code": func_data.get("assembly_code", ""),
                "function_signature": func_data.get("function_signature", ""),
                "function_signature_extended": func_data.get("function_signature_extended", ""),
                "string_literals": func_data.get("string_literals", []),
                "outbound_xrefs": func_data.get("simple_outbound_xrefs", []),
                "inbound_xrefs": func_data.get("simple_inbound_xrefs", []),
            }
    return preloaded


# ---------------------------------------------------------------------------
# Thin-wrapper detection and cross-module code preloading
# ---------------------------------------------------------------------------

def detect_thin_wrappers(
    entry_points: list[dict],
    target_module: str,
) -> list[dict]:
    """Detect entry points that are thin wrappers delegating to another module.

    A thin wrapper is identified heuristically: if an entry point has exactly
    one outbound xref that resolves to a function in a *different* module
    (excluding internal/library stubs), it is likely a single-return
    delegation like ``return OtherModule_Func(...);``.

    This is a data-only check using the ``simple_outbound_xrefs`` already
    present on each entry point -- no additional script calls are made.

    Returns
    -------
    list of ``{"method": str, "target_module": str, "target_function": str}``
    """
    SKIP_MODULES = frozenset({"internal", "data", ""})
    wrappers: list[dict] = []
    for ep in entry_points:
        fname = ep.get("function_name", "")
        xrefs = ep.get("simple_outbound_xrefs", [])
        if not isinstance(xrefs, list) or not xrefs:
            continue

        cross_module: list[dict[str, str]] = []
        for x in xrefs:
            if not isinstance(x, dict):
                continue
            mod = x.get("module_name", "")
            name = x.get("name", x.get("function_name", ""))
            if mod and mod not in SKIP_MODULES and mod.lower() != target_module.lower() and name:
                cross_module.append({"module": mod, "function": name})

        if len(cross_module) == 1:
            wrappers.append({
                "method": fname,
                "target_module": cross_module[0]["module"],
                "target_function": cross_module[0]["function"],
            })

    return wrappers


def preload_cross_module_code(
    thin_wrappers: list[dict],
) -> dict[str, dict]:
    """Resolve target-module DBs and preload code for thin-wrapper targets.

    For each wrapper returned by :func:`detect_thin_wrappers`, resolves the
    target module's analysis DB and extracts the delegation target's
    decompiled code, signature, string literals, and outbound xrefs.

    Returns a dict keyed by wrapper method name.
    """
    if not thin_wrappers:
        return {}

    module_dbs: dict[str, str | None] = {}
    for w in thin_wrappers:
        mod = w["target_module"]
        if mod not in module_dbs:
            db_result = run_skill_script(
                "decompiled-code-extractor",
                "find_module_db.py",
                [mod, "--json"],
                timeout=15,
                json_output=True,
            )
            if db_result.get("success"):
                db_data = db_result.get("json_data", {})
                module_dbs[mod] = db_data.get("db_path") or None
            else:
                module_dbs[mod] = None

    preloaded: dict[str, dict] = {}
    for w in thin_wrappers:
        target_db = module_dbs.get(w["target_module"])
        if not target_db:
            continue

        status_message(f"  Loading {w['target_function']} from {w['target_module']}...")
        result = run_skill_script(
            "decompiled-code-extractor",
            "extract_function_data.py",
            [target_db, "--function", w["target_function"], "--json"],
            timeout=30,
            json_output=True,
        )
        if not result.get("success"):
            continue

        func_data = result.get("json_data", {})
        preloaded[w["method"]] = {
            "target_module": w["target_module"],
            "target_function": func_data.get("function_name", w["target_function"]),
            "target_function_id": func_data.get("function_id"),
            "target_db_path": target_db,
            "decompiled_code": func_data.get("decompiled_code", ""),
            "function_signature": func_data.get("function_signature_extended", ""),
            "string_literals": func_data.get("string_literals", []),
            "outbound_xrefs": func_data.get("simple_outbound_xrefs", []),
        }

    return preloaded


# ---------------------------------------------------------------------------
# Delay-load IAT stub detection
# ---------------------------------------------------------------------------

_THUNK_DISPATCHER_SUBSTRINGS = ("_tailMerge_", "delayLoadHelper", "__delayLoadHelper")


def is_delay_load_stub(
    outbound_xrefs: list[dict],
    inbound_xrefs: list[dict],
    function_name: str = "",
) -> bool:
    """Detect delay-load IAT stubs using IDA xref ground truth.

    A delay-load IAT stub is a compiler-generated thunk whose sole outbound
    callee (excluding self-references and Offset-type import entries) is a
    thunk dispatcher (``_tailMerge_*`` or ``__delayLoadHelper*``) and which
    has zero application-code inbound callers.

    Requires BOTH checks to avoid false-positives on legitimate thin wrappers
    that delegate to a single cross-module function.
    """
    call_callees: set[str] = set()
    for xref in outbound_xrefs:
        name = (
            xref.get("callee_name")
            or xref.get("function_name")
            or xref.get("name")
            or ""
        )
        if not name:
            continue
        xref_type = str(xref.get("xref_type", xref.get("type", ""))).lower()
        if "offset" in xref_type:
            continue
        if name == function_name:
            continue
        call_callees.add(name)

    if not call_callees:
        return False

    thunk_callees = {
        n for n in call_callees
        if any(sub in n for sub in _THUNK_DISPATCHER_SUBSTRINGS)
    }
    if not thunk_callees:
        return False
    if call_callees - thunk_callees:
        return False

    for xref in inbound_xrefs:
        xref_type = str(xref.get("type", xref.get("xref_type", ""))).lower()
        if "call" in xref_type or xref_type == "code":
            return False

    return True


# ---------------------------------------------------------------------------
# Vulnerability pattern matching
# ---------------------------------------------------------------------------

def match_vulnerability_patterns(
    analyzed_methods: list[dict],
    callgraph_edges: list[dict],
    ipc_type: str = "rpc",
) -> list[dict]:
    """Match methods against known vulnerability pattern signals.

    Generates a prioritized must-analyze worklist based on heuristic
    pattern matching against the method's security annotations and
    callgraph structure.  Does NOT perform code analysis -- it uses
    the pre-computed security dict and callgraph edges from the threat
    model and context preparation phases.

    Parameters
    ----------
    analyzed_methods:
        List of method dicts from the threat model's ``analyzed_methods``,
        each containing ``function_name``, ``security``, and optionally
        ``opnum``, ``auth_level``, ``security_posture``, ``trust_boundary``.
    callgraph_edges:
        List of edge dicts ``{"from": "mod::func", "to": "mod::func"}``.
    ipc_type:
        One of ``"rpc"``, ``"com"``, ``"winrt"`` -- selects the pattern
        set to match against.

    Returns
    -------
    List of ``{"method": str, "pattern_id": str, "signal": str,
    "priority": "high"|"medium"|"low"}`` entries sorted by priority.
    """
    _PRIORITY_ORDER = {"high": 0, "medium": 1, "low": 2}

    hits: list[dict] = []

    for method in analyzed_methods:
        name = method.get("function_name", "")

        if method.get("is_infrastructure_stub"):
            hits.append({
                "method": name,
                "pattern_id": "suspected_infrastructure_stub",
                "signal": "Delay-load IAT stub (confirm by code reading before excluding)",
                "priority": "low",
            })
            continue
        sec = method.get("security", {})
        if not isinstance(sec, dict):
            sec = {}

        has_impersonation = sec.get("has_impersonation", False)
        has_access_check = sec.get("has_access_check", False)
        dangerous_ops = sec.get("dangerous_system_ops", [])
        impersonation_pattern = sec.get("impersonation_pattern", "")
        total_callees = sec.get("total_callees_scanned", 0)

        # -- Common patterns (all IPC types) --

        if not has_impersonation and dangerous_ops:
            hits.append({
                "method": name,
                "pattern_id": "missing_impersonation_dangerous",
                "signal": f"No impersonation with {len(dangerous_ops)} dangerous op(s)",
                "priority": "high",
            })

        if not has_access_check and not has_impersonation and total_callees > 0:
            hits.append({
                "method": name,
                "pattern_id": "no_access_check_no_impersonation",
                "signal": "Neither access check nor impersonation found",
                "priority": "high",
            })

        if impersonation_pattern == "missing_revert":
            hits.append({
                "method": name,
                "pattern_id": "impersonation_without_revert",
                "signal": "Impersonation without matching revert",
                "priority": "medium",
            })

        if sec.get("has_indirect_dangerous_ops"):
            hits.append({
                "method": name,
                "pattern_id": "indirect_dangerous_call",
                "signal": "Calls dangerous API through function pointer (indirect)",
                "priority": "high",
            })

        # -- Subcategory-aware patterns (all IPC types) --

        subcats = sec.get("dangerous_op_subcategories", {})

        if not has_impersonation and subcats.get("ntlm_coercion"):
            hits.append({
                "method": name,
                "pattern_id": "ntlm_coercion_risk",
                "signal": f"No impersonation with NTLM-coercion-capable API(s): {', '.join(subcats['ntlm_coercion'])}",
                "priority": "high",
            })

        if not has_impersonation and subcats.get("file_io_system"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_file_io",
                "signal": f"No impersonation with file I/O API(s): {', '.join(subcats['file_io_system'])}",
                "priority": "high",
            })

        if not has_impersonation and subcats.get("process_creation"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_process_creation",
                "signal": f"No impersonation with process-creation API(s): {', '.join(subcats['process_creation'])}",
                "priority": "high",
            })

        if not has_impersonation and subcats.get("code_loading"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_code_loading",
                "signal": f"No impersonation with code-loading API(s): {', '.join(subcats['code_loading'])}",
                "priority": "medium",
            })

        if not has_impersonation and subcats.get("device_control"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_device_control",
                "signal": f"No impersonation with device-control API(s): {', '.join(subcats['device_control'])}",
                "priority": "high",
            })

        if not has_impersonation and subcats.get("registry_write"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_registry_write",
                "signal": f"No impersonation with registry-write API(s): {', '.join(subcats['registry_write'])}",
                "priority": "medium",
            })

        if not has_impersonation and subcats.get("service_control"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_service_control",
                "signal": f"No impersonation with service-control API(s): {', '.join(subcats['service_control'])}",
                "priority": "high",
            })

        if not has_impersonation and subcats.get("token_manipulation"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_token_manipulation",
                "signal": f"No impersonation with token API(s): {', '.join(subcats['token_manipulation'])}",
                "priority": "high",
            })

        if not has_impersonation and subcats.get("handle_duplication"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_handle_duplication",
                "signal": f"No impersonation with handle-duplication API(s): {', '.join(subcats['handle_duplication'])}",
                "priority": "high",
            })

        if not has_impersonation and subcats.get("security_descriptor_write"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_sd_write",
                "signal": f"No impersonation with SD-write API(s): {', '.join(subcats['security_descriptor_write'])}",
                "priority": "high",
            })

        if subcats.get("privilege_adjustment"):
            hits.append({
                "method": name,
                "pattern_id": "privilege_adjustment_process_wide",
                "signal": f"Process-wide privilege adjustment via: {', '.join(subcats['privilege_adjustment'])}",
                "priority": "medium",
            })

        if not has_impersonation and subcats.get("symbolic_link"):
            hits.append({
                "method": name,
                "pattern_id": "unimpersonated_symbolic_link",
                "signal": f"No impersonation with symlink API(s): {', '.join(subcats['symbolic_link'])}",
                "priority": "medium",
            })

        # -- LPE/SBX investigation hints (local identity gate detected) --
        # These generate worklist entries the AI scanner reads as hints --
        # the scanner must read code to decide if the hint is a real finding.

        if sec.get("has_local_identity_gate"):
            if subcats.get("session_token_retrieval") and not has_impersonation:
                hits.append({
                    "method": name,
                    "pattern_id": "investigate_local_caller_session_token",
                    "signal": "Local identity gate + session-token retrieval without impersonation",
                    "priority": "high",
                })

            if subcats.get("handle_duplication") and not has_impersonation:
                hits.append({
                    "method": name,
                    "pattern_id": "investigate_local_caller_handle_dup",
                    "signal": "Local identity gate + handle duplication without impersonation",
                    "priority": "high",
                })

            if subcats.get("token_manipulation") and not has_impersonation:
                hits.append({
                    "method": name,
                    "pattern_id": "investigate_local_caller_token_manip",
                    "signal": "Local identity gate + token manipulation without impersonation",
                    "priority": "high",
                })

            if subcats.get("security_descriptor_write") and not has_impersonation:
                hits.append({
                    "method": name,
                    "pattern_id": "investigate_local_caller_sd_write",
                    "signal": "Local identity gate + SD write without impersonation",
                    "priority": "medium",
                })

        all_callees_in_chain = set(dangerous_ops)
        for op in sec.get("dangerous_system_ops", []):
            all_callees_in_chain.add(op)
        if "RtlValidRelativeSecurityDescriptor" in all_callees_in_chain:
            hits.append({
                "method": name,
                "pattern_id": "sd_validation_weak",
                "signal": "Uses RtlValidRelativeSecurityDescriptor (known weak SD validation)",
                "priority": "medium",
            })

        # -- RPC-specific patterns --

        if ipc_type == "rpc":
            if "SetInfo" in name or "GetInfo" in name:
                hits.append({
                    "method": name,
                    "pattern_id": "single_gate_dispatch",
                    "signal": "Info dispatch handler may share one access check for multiple levels",
                    "priority": "medium",
                })

            if "Transport" in name and not has_access_check:
                hits.append({
                    "method": name,
                    "pattern_id": "transport_manipulation",
                    "signal": "Transport method without access check",
                    "priority": "high",
                })

            for keyword in ("Canonicalize", "Validate", "Compare", "PathType"):
                if keyword in name:
                    hits.append({
                        "method": name,
                        "pattern_id": "no_check_utility",
                        "signal": f"Utility function '{keyword}' exposed as handler",
                        "priority": "medium",
                    })
                    break

        # -- COM-specific patterns --

        elif ipc_type == "com":
            posture = method.get("security_posture", "")

            if "critical_unprotected" in posture:
                hits.append({
                    "method": name,
                    "pattern_id": "system_oop_no_impersonation",
                    "signal": "Critical unprotected COM server",
                    "priority": "high",
                })

            if method.get("can_elevate") or "elevatable" in posture:
                hits.append({
                    "method": name,
                    "pattern_id": "elevation_target",
                    "signal": "COM method on elevation-capable server",
                    "priority": "high",
                })

        # -- WinRT-specific patterns --

        elif ipc_type == "winrt":
            trust_boundary = method.get("trust_boundary", "")

            if "base_trust_system" in trust_boundary:
                hits.append({
                    "method": name,
                    "pattern_id": "base_trust_system",
                    "signal": "WinRT method at base trust system level",
                    "priority": "high",
                })

            winrt_patterns = method.get("winrt_patterns")
            if winrt_patterns is None:
                winrt_patterns = sec.get("winrt_patterns")
            if isinstance(winrt_patterns, dict) and not winrt_patterns.get(
                "has_capability_check"
            ):
                hits.append({
                    "method": name,
                    "pattern_id": "missing_capability_check",
                    "signal": "No capability check in WinRT handler",
                    "priority": "medium",
                })

        # -- Validation API signal categories (Fix 12 Signal B) --

        validation_cats = sec.get("validation_api_categories", {})
        for cat, apis in validation_cats.items():
            if cat == "structured_input_validation" and ipc_type != "com":
                continue
            if isinstance(apis, list):
                api_str = ", ".join(apis)
            else:
                api_str = str(apis)
            hits.append({
                "method": name,
                "pattern_id": cat,
                "signal": f"Validation API(s) in callgraph: {api_str}",
                "priority": "medium",
            })

    hits.sort(key=lambda h: (_PRIORITY_ORDER.get(h["priority"], 9), h["method"]))
    return hits


# ---------------------------------------------------------------------------
# Global access-check flag detection (Fix 6)
# ---------------------------------------------------------------------------

_GLOBAL_EXCLUDE_PATTERNS = (
    "SecurityObject", "SecurityDescriptor", "Lock",
    "CriticalSection", "ListHead", "Mutex", "Event", "Semaphore",
)

_GLOBAL_EXCLUDE_PREFIXES = (
    "__security_",
    "WPP_",
    "__guard_",
    "__GSHandler",
)


def _build_import_name_set(db) -> set[str]:
    """Build a set of all imported API names from the module's imports table / file_info.

    Handles both the Schema v3/v4 relational ``imports`` table (via
    ``db.get_imports()``) and the ``file_info.imports`` JSON list of DLL-group
    dicts containing ``functions`` entries.
    """
    from .individual_analysis_db import import_function_name
    from .individual_analysis_db.records import is_json_sentinel_dict

    names: set[str] = set()

    if hasattr(db, "get_imports"):
        try:
            for row in db.get_imports():
                if not isinstance(row, dict) or is_json_sentinel_dict(row):
                    continue
                fn = import_function_name(row)
                if fn:
                    names.add(fn)
                for key in ("raw_name", "mangled_name", "raw_name_mangled", "name"):
                    val = row.get(key, "")
                    if val:
                        names.add(val)
        except Exception:
            pass

    fi = db.get_file_info()
    if not fi:
        return names
    imports = fi.parsed_imports
    if not imports:
        return names

    def _add_from_func_entry(entry):
        if isinstance(entry, str):
            names.add(entry)
        elif isinstance(entry, dict) and not is_json_sentinel_dict(entry):
            for key in ("function_name", "raw_name", "mangled_name", "raw_name_mangled", "name"):
                val = entry.get(key, "")
                if val:
                    names.add(val)

    if isinstance(imports, list):
        for item in imports:
            if isinstance(item, dict) and is_json_sentinel_dict(item):
                continue
            if isinstance(item, dict) and "functions" in item:
                for func in item.get("functions", []):
                    _add_from_func_entry(func)
            else:
                _add_from_func_entry(item)
    elif isinstance(imports, dict) and not is_json_sentinel_dict(imports):
        for dll_funcs in imports.values():
            if isinstance(dll_funcs, list):
                for func in dll_funcs:
                    _add_from_func_entry(func)

    return names


def detect_global_access_check_flags(
    db_path: str,
    analyzed_methods: list[dict],
) -> dict[str, dict]:
    """Detect global boolean flags that gate access checks in IPC handlers.

    Scans each handler's ``global_var_accesses`` for globals read by
    multiple handlers that also call access-check APIs.  For each
    candidate flag, finds all write sites across the module.

    Returns ``{var_name: {address, type, methods_gated, write_sites, ...}}``.
    """
    handlers_with_access_checks: set[str] = set()
    handler_names: list[str] = []
    for m in analyzed_methods:
        fname = m.get("function_name", "")
        handler_names.append(fname)
        sec = m.get("security", {})
        if isinstance(sec, dict) and sec.get("has_access_check"):
            handlers_with_access_checks.add(fname)

    if not handlers_with_access_checks:
        return {}

    try:
        with open_individual_analysis_db(db_path) as db:
            import_names = _build_import_name_set(db)
            all_func_names = set(db.get_function_names())
            known_callable = import_names | all_func_names

            records_map = db.get_functions_by_names(handler_names)

            addr_to_handlers: dict[str, list[str]] = {}
            addr_to_info: dict[str, dict] = {}

            for fname in handlers_with_access_checks:
                recs = records_map.get(fname, [])
                if not recs:
                    continue
                rec = recs[0]
                gva = rec.parsed_global_var_accesses
                if not gva or not isinstance(gva, list):
                    continue

                for g in gva:
                    if not isinstance(g, dict):
                        continue
                    if g.get("access_type") != "Read":
                        continue
                    gname = g.get("name", "")
                    address = g.get("address", "")

                    if gname.startswith("__imp_") or gname in known_callable:
                        continue
                    if gname.startswith("_o_"):
                        continue
                    if any(gname.startswith(pfx) for pfx in _GLOBAL_EXCLUDE_PREFIXES):
                        continue
                    if any(pat in gname for pat in _GLOBAL_EXCLUDE_PATTERNS):
                        continue

                    key = address or gname
                    addr_to_handlers.setdefault(key, []).append(fname)
                    if key not in addr_to_info:
                        addr_to_info[key] = {"address": address, "name": gname}

            candidates = {
                k: v for k, v in addr_to_handlers.items()
                if len(set(v)) >= 2
            }
            if not candidates:
                return {}

            result: dict[str, dict] = {}
            for key, handler_list in candidates.items():
                info = addr_to_info[key]
                search_term = info["name"] or info["address"]

                write_sites: list[str] = []
                try:
                    write_funcs = db.search_by_json_field(
                        "global_var_accesses", search_term,
                    )
                    for wf in write_funcs:
                        wgva = wf.parsed_global_var_accesses
                        if not wgva or not isinstance(wgva, list):
                            continue
                        for wg in wgva:
                            if not isinstance(wg, dict):
                                continue
                            if wg.get("access_type") != "Write":
                                continue
                            if (wg.get("address") == info["address"]
                                    or wg.get("name") == info["name"]):
                                write_sites.append(wf.function_name or "")
                                break
                except Exception:
                    pass

                var_name = info["name"] or key
                result[var_name] = {
                    "address": info["address"],
                    "type": "access_check_gate",
                    "methods_gated": sorted(set(handler_list)),
                    "write_sites": sorted(set(ws for ws in write_sites if ws)),
                    "confidence": "high",
                    "always_set_before_ipc_registration": None,
                }

            return result
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Must-analyze worklist deduplication by root-cause (Fix 7)
# ---------------------------------------------------------------------------

_PATTERN_TO_SUBCATEGORY: dict[str, str] = {
    "privilege_adjustment_process_wide": "privilege_adjustment",
    "unimpersonated_token_manipulation": "token_manipulation",
    "unimpersonated_handle_duplication": "handle_duplication",
    "unimpersonated_sd_write": "security_descriptor_write",
    "unimpersonated_symbolic_link": "symbolic_link",
}


def deduplicate_must_analyze_worklist(
    must_analyze: list[dict],
    db_path: str,
) -> list[dict]:
    """Deduplicate must_analyze entries by root-cause function.

    For signal categories tied to specific dangerous-API subcategories,
    queries the DB to find the nearest application-level function that
    directly calls the API.  When multiple entry points share the same
    root-cause function, replaces the per-entry-point entries with a
    single entry per root cause that lists all affected entry points.

    Returns the (possibly shortened) worklist, sorted by priority.
    """
    from helpers.security_patterns import DANGEROUS_OP_SUBCATEGORIES

    if not must_analyze:
        return must_analyze

    by_pattern: dict[str, list[dict]] = {}
    for entry in must_analyze:
        pid = entry.get("pattern_id", "")
        by_pattern.setdefault(pid, []).append(entry)

    patterns_to_dedup = {
        pid for pid in by_pattern
        if pid in _PATTERN_TO_SUBCATEGORY and len(by_pattern[pid]) >= 2
    }
    if not patterns_to_dedup:
        return must_analyze

    deduped_patterns: dict[str, list[dict]] = {}

    try:
        with open_individual_analysis_db(db_path) as db:
            for pattern_id in patterns_to_dedup:
                subcat = _PATTERN_TO_SUBCATEGORY[pattern_id]
                apis = DANGEROUS_OP_SUBCATEGORIES.get(subcat, frozenset())
                if not apis:
                    continue

                entries = by_pattern[pattern_id]
                entry_point_names = {e.get("method", "") for e in entries}

                root_causes: dict[str, set[str]] = {}
                for api_name in apis:
                    try:
                        callers = db.search_by_json_field(
                            "simple_outbound_xrefs", api_name,
                        )
                    except Exception:
                        continue
                    for caller in callers:
                        cname = caller.function_name or ""
                        if cname:
                            root_causes.setdefault(cname, set()).add(api_name)

                internal_roots = {
                    rc: api_set for rc, api_set in root_causes.items()
                    if rc not in entry_point_names
                }

                if internal_roots:
                    deduped_entries: list[dict] = []
                    for root_func, api_set in internal_roots.items():
                        deduped_entries.append({
                            "method": root_func,
                            "pattern_id": pattern_id,
                            "signal": entries[0].get("signal", ""),
                            "priority": entries[0].get("priority", "medium"),
                            "root_cause": True,
                            "dangerous_api": sorted(api_set)[0],
                            "via_entry_points": sorted(entry_point_names),
                            "via_entry_point_count": len(entry_point_names),
                        })
                    deduped_patterns[pattern_id] = deduped_entries
    except Exception:
        return must_analyze

    if not deduped_patterns:
        return must_analyze

    result: list[dict] = []
    for entry in must_analyze:
        if entry.get("pattern_id", "") not in deduped_patterns:
            result.append(entry)

    for entries in deduped_patterns.values():
        result.extend(entries)

    _PRIO = {"high": 0, "medium": 1, "low": 2}
    result.sort(key=lambda h: (_PRIO.get(h.get("priority", ""), 9), h.get("method", "")))
    return result


# ---------------------------------------------------------------------------
# Group subdivision for parallel scanner launch
# ---------------------------------------------------------------------------

_SECONDARY_AXIS: dict[str, str] = {
    "rpc": "interface_id",
    "com": "clsid",
    "winrt": "class_name",
}


def subdivide_large_group(
    group_key: str,
    methods: list[dict],
    ipc_type: str,
    max_group_size: int = 30,
    min_subgroup_size: int = 5,
) -> dict[str, list[dict]]:
    """Split a group exceeding *max_group_size* using a secondary axis.

    Returns ``{sub_key: methods_list}``.  If no valid split exists (the
    secondary axis produces only one bucket, or every sub-group would be
    smaller than *min_subgroup_size*), returns the original group unsplit.
    """
    if len(methods) <= max_group_size:
        return {group_key: methods}

    axis = _SECONDARY_AXIS.get(ipc_type, "")
    if not axis:
        return {group_key: methods}

    buckets: dict[str, list[dict]] = {}
    for m in methods:
        sub_key = m.get(axis, "default")
        buckets.setdefault(sub_key, []).append(m)

    if len(buckets) <= 1:
        return {group_key: methods}

    sorted_keys = sorted(buckets.keys(), key=lambda k: -len(buckets[k]))

    merged = True
    while merged:
        merged = False
        new_keys = []
        for k in sorted_keys:
            if k not in buckets:
                continue
            if len(buckets[k]) < min_subgroup_size:
                target = None
                for candidate in sorted_keys:
                    if candidate != k and candidate in buckets:
                        target = candidate
                        break
                if target is not None:
                    buckets[target].extend(buckets.pop(k))
                    merged = True
                    continue
            new_keys.append(k)
        sorted_keys = sorted(buckets.keys(), key=lambda k: -len(buckets[k]))

    if len(buckets) <= 1:
        return {group_key: methods}

    still_oversized = any(len(v) > max_group_size for v in buckets.values())
    if still_oversized:
        return {group_key: methods}

    return {f"{group_key}__{sub_key}": sub_methods for sub_key, sub_methods in buckets.items()}


# ---------------------------------------------------------------------------
# Handler delegation map (Change 3)
# ---------------------------------------------------------------------------

def build_handler_delegation_map(
    entry_points: list[dict],
    db_path: str,
) -> dict[str, dict]:
    """For each IPC handler, identify its primary internal callee.

    Reads each handler's decompiled code and outbound xrefs to determine
    whether it delegates to a single internal function (thin wrapper) or
    has its own logic.  Handlers sharing the same delegate are grouped in
    ``shared_with``.

    Returns ``{handler_name: {delegate, delegate_module, shared_with,
    has_pre_delegation_logic, xref_count}}``.
    """
    from helpers.individual_analysis_db import open_individual_analysis_db
    from helpers.decompiled_parser import extract_function_calls

    delegation_map: dict[str, dict] = {}

    with db_error_handler(db_path, "building handler delegation map"):
        with open_individual_analysis_db(db_path) as db:
            fi = db.get_file_info()
            target_module = (fi.file_name or "").lower() if fi else ""

            for ep in entry_points:
                fname = ep.get("function_name", ep.get("handler_function", ""))
                if not fname:
                    continue

                matches = db.get_function_by_name(fname)
                if not matches:
                    delegation_map[fname] = {
                        "delegate": None,
                        "delegate_module": None,
                        "shared_with": [],
                        "has_pre_delegation_logic": False,
                        "xref_count": 0,
                    }
                    continue

                rec = matches[0]
                xrefs_raw = rec.simple_outbound_xrefs or "[]"
                try:
                    xrefs = json.loads(xrefs_raw) if isinstance(xrefs_raw, str) else xrefs_raw
                except (json.JSONDecodeError, TypeError):
                    xrefs = []

                internal_callees = []
                for x in xrefs:
                    if not isinstance(x, dict):
                        continue
                    mod = x.get("module_name", "")
                    callee_name = x.get("name", x.get("function_name", ""))
                    if not callee_name:
                        continue
                    if not mod or mod.lower() == target_module or mod == "internal":
                        internal_callees.append(callee_name)

                code = rec.decompiled_code or ""
                parsed_calls = extract_function_calls(code) if code else []
                pre_delegation = len(parsed_calls) > 1 or "if " in code[:500]

                delegate = internal_callees[0] if len(internal_callees) == 1 else None
                delegation_map[fname] = {
                    "delegate": delegate,
                    "delegate_module": target_module if delegate else None,
                    "shared_with": [],
                    "has_pre_delegation_logic": pre_delegation,
                    "xref_count": len(xrefs),
                }

    delegate_to_handlers: dict[str, list[str]] = defaultdict(list)
    for handler, info in delegation_map.items():
        if info["delegate"]:
            delegate_to_handlers[info["delegate"]].append(handler)

    for handler, info in delegation_map.items():
        if info["delegate"]:
            info["shared_with"] = [
                h for h in delegate_to_handlers[info["delegate"]]
                if h != handler
            ]

    return delegation_map


# ---------------------------------------------------------------------------
# RPC dispatch table opnum resolution
# ---------------------------------------------------------------------------

def resolve_dispatch_table_opnums(
    db_path: str,
    registration_functions: list[str] | None = None,
) -> dict[str, int]:
    """Resolve handler function → opnum by parsing RPC interface registration.

    Scans registration functions (default: ``ServiceMain``) for
    ``RpcServerRegisterIfEx`` calls, extracts the interface descriptor
    address, then reads the dispatch table function pointers from the
    DB's global data to map each position (opnum) to a handler name.

    Returns ``{function_name: opnum}`` for every resolved slot.
    """
    import re as _re

    if registration_functions is None:
        registration_functions = ["ServiceMain", "XsStartXactsrv", "SsInitialize"]

    opnum_map: dict[str, int] = {}
    interface_addrs: list[str] = []

    for reg_func in registration_functions:
        result = run_skill_script(
            "decompiled-code-extractor",
            "extract_function_data.py",
            [db_path, "--function", reg_func, "--json"],
            timeout=30,
            json_output=True,
        )
        if not result.get("success"):
            continue
        code = result.get("json_data", {}).get("decompiled_code", "")
        if not code:
            continue
        for m in _re.finditer(r'RpcServerRegisterIfEx\s*\(\s*&?(unk_[0-9A-Fa-f]+)', code):
            addr = m.group(1)
            if addr not in interface_addrs:
                interface_addrs.append(addr)

    if not interface_addrs:
        return opnum_map

    try:
        from helpers import open_individual_analysis_db as _open_db
        from helpers.individual_analysis_db import parse_json_safe
    except ImportError:
        return opnum_map

    with db_error_handler(db_path, "resolving dispatch table opnums"):
        with _open_db(db_path) as db:
            for func in db.get_all_functions():
                fname = func.function_name or ""
                xrefs = parse_json_safe(getattr(func, "simple_inbound_xrefs", "[]")) or []
                for iaddr in interface_addrs:
                    if iaddr in fname:
                        out_xrefs = parse_json_safe(getattr(func, "simple_outbound_xrefs", "[]")) or []
                        for idx, xref in enumerate(out_xrefs):
                            target = xref.get("function_name", "") if isinstance(xref, dict) else str(xref)
                            if target and target not in opnum_map:
                                opnum_map[target] = idx

    return opnum_map


# ---------------------------------------------------------------------------
# Service invariant extraction (Change 5)
# ---------------------------------------------------------------------------

_DEFAULT_ENTRY_POINTS = [
    "ServiceMain", "SvcMain", "SvcCtrlMain",
    "DllMain", "DllRegisterServer",
    "wmain", "wWinMain", "WinMain", "main",
]


def extract_service_invariants(
    db_path: str,
    module_name: str,
    service_entry: str | None = None,
) -> dict[str, Any]:
    """Extract runtime invariants from the service's initialization code.

    Reads the service entry point and related init functions to determine
    service account, token privileges, global flag initialization ordering
    relative to RPC/COM registration, and initialization sequence.

    When *service_entry* is ``None``, tries common entry point names
    (``ServiceMain``, ``DllMain``, ``wmain``, etc.) in order and uses the
    first one found in the DB.

    Returns a dict with ``service_account``, ``known_privileges``,
    ``global_flags``, and ``init_sequence``.
    """
    invariants: dict[str, Any] = {
        "service_account": "unknown",
        "known_privileges": [],
        "global_flags": [],
        "init_sequence": [],
        "rpc_registered_before_flags": False,
    }

    from .individual_analysis_db.records import has_real_decompiled

    candidates = [service_entry] if service_entry else _DEFAULT_ENTRY_POINTS
    result = None
    for candidate in candidates:
        r = run_skill_script(
            "decompiled-code-extractor",
            "extract_function_data.py",
            [db_path, "--function", candidate, "--json"],
            timeout=30,
            json_output=True,
        )
        if r.get("success") and has_real_decompiled(
            r.get("json_data", {}).get("decompiled_code")
        ):
            result = r
            break

    if not result or not result.get("success"):
        return invariants

    func_data = result.get("json_data", {})
    code = func_data.get("decompiled_code", "")
    if not has_real_decompiled(code):
        return invariants

    import re

    if "LocalSystem" in code or "SYSTEM" in code:
        invariants["service_account"] = "LocalSystem"
    elif "LocalService" in code:
        invariants["service_account"] = "LocalService"
    elif "NetworkService" in code:
        invariants["service_account"] = "NetworkService"

    priv_pattern = re.compile(
        r'Se\w+Privilege|SE_\w+_NAME',
    )
    for m in priv_pattern.finditer(code):
        priv = m.group(0)
        if priv not in invariants["known_privileges"]:
            invariants["known_privileges"].append(priv)

    rpc_reg_line = -1
    flag_set_lines: list[tuple[int, str]] = []
    for i, line in enumerate(code.splitlines()):
        if "RpcServerRegisterIf" in line or "RpcServerUseProtseq" in line:
            if rpc_reg_line < 0:
                rpc_reg_line = i
            invariants["init_sequence"].append({"line": i, "event": "rpc_register"})
        elif "CoRegisterClassObject" in line:
            if rpc_reg_line < 0:
                rpc_reg_line = i
            invariants["init_sequence"].append({"line": i, "event": "com_register"})
        flag_match = re.match(
            r'\s*(g_\w+|dword_[0-9A-Fa-f]+)\s*=\s*(0x[0-9A-Fa-f]+|\d+|TRUE|FALSE)',
            line
        )
        if flag_match:
            flag_name = flag_match.group(1)
            flag_value = flag_match.group(2)
            flag_set_lines.append((i, flag_name, flag_value))
            invariants["init_sequence"].append(
                {"line": i, "event": "flag_set", "flag": flag_name, "value": flag_value}
            )

    # Group writes by flag name and emit one consolidated entry per flag.
    # This prevents contradictory set_before_registration entries when a flag is
    # written to 1 during startup (before RPC) and 0 during shutdown (after RPC).
    _by_flag: dict[str, list] = {}
    for _ln, _fname, _fval in flag_set_lines:
        _by_flag.setdefault(_fname, []).append((_ln, _fval))

    def _is_nonzero(v: str) -> bool:
        return v.upper() not in ("0", "FALSE", "0X0", "0x0")

    for flag_name, writes in _by_flag.items():
        pre_reg  = [(ln, v) for ln, v in writes if rpc_reg_line >= 0 and ln < rpc_reg_line]
        post_reg = [(ln, v) for ln, v in writes if rpc_reg_line < 0 or ln >= rpc_reg_line]
        active_pre  = [v for _, v in pre_reg  if _is_nonzero(v)]
        only_zeroed = bool(post_reg) and all(not _is_nonzero(v) for _, v in post_reg)
        invariants["global_flags"].append({
            "flag": flag_name,
            "set_before_registration": bool(active_pre),
            "set_to_nonzero_before_registration": bool(active_pre),
            "set_after_registration_only_during_shutdown": only_zeroed,
            "runtime_state_during_ipc": "active" if active_pre else "inactive",
            "note": (
                "Non-zero before RPC/COM registration; zero-written only in shutdown path"
                if active_pre and only_zeroed else None
            ),
        })

    if rpc_reg_line >= 0 and flag_set_lines:
        invariants["rpc_registered_before_flags"] = all(
            ln > rpc_reg_line for ln, _, _ in flag_set_lines
        )

    return invariants


# ---------------------------------------------------------------------------
# Finding-adjacent handler expansion (Change 9)
# ---------------------------------------------------------------------------

def expand_dangerous_helper_callers(
    findings: list[dict],
    handler_delegation_map: dict[str, dict],
    all_handler_names: list[str],
    already_covered: set[str],
) -> list[dict]:
    """Find IPC handlers that also call the same vulnerable internal function.

    For each finding's call chain, identifies the internal helper functions.
    Then checks the ``handler_delegation_map`` to find other handlers that
    delegate to the same helper but were not already covered by findings,
    false_leads, or verified_delegations.

    Returns a list of ``{"handler": str, "shares_delegate_with_finding":
    str, "delegate": str}`` for uncovered handlers.
    """
    finding_delegates: set[str] = set()
    for f in findings:
        chain = f.get("call_chain", [])
        for func_name in chain:
            finding_delegates.add(func_name)
        verification = f.get("verification_subgraph", {})
        for node in verification.get("must_read", []):
            if isinstance(node, str):
                finding_delegates.add(node)
            elif isinstance(node, dict):
                finding_delegates.add(node.get("function", ""))

    uncovered: list[dict] = []
    for handler_name in all_handler_names:
        if handler_name in already_covered:
            continue
        info = handler_delegation_map.get(handler_name, {})
        delegate = info.get("delegate")
        if delegate and delegate in finding_delegates:
            uncovered.append({
                "handler": handler_name,
                "shares_delegate_with_finding": next(
                    (f.get("function_name", f.get("location", ""))
                     for f in findings
                     if delegate in f.get("call_chain", [])),
                    "unknown",
                ),
                "delegate": delegate,
            })

    return uncovered
