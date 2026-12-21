"""Build a WinRT-specific threat model for AI-driven WinRT security auditing.

Extends the generic threat model with WinRT server metadata, per-method
security analysis using depth-4 callgraph scanning, method grouping by
trust boundary level (combining code analysis with WinRT index metadata),
pseudo-IDL enrichment, and WinRT-specific pattern detection.

Outputs a structured JSON document that anchors the scanning agent with
WinRT-specific security context.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))

from _common import (
    WORKSPACE_ROOT,
    db_error_handler,
    emit_error,
    emit_json,
    ErrorCode,
    open_individual_analysis_db,
    resolve_db_path,
    safe_parse_args,
    status_message,
)
from _security_analysis import (
    analyze_method_security_deep,
    analyze_method_security_shallow,
    build_indirect_call_map,
    decode_activation_filter_policy,
    detect_winrt_specific_patterns,
    extract_callee_names,
    infer_trust_boundary_level,
)
from helpers.ipc_audit_common import (
    build_handler_delegation_map,
    deduplicate_must_analyze_worklist,
    detect_global_access_check_flags,
    detect_thin_wrappers,
    discover_ipc_entry_points,
    load_classification_summary,
    load_module_metadata,
    load_module_profile,
    match_vulnerability_patterns,
    preload_cross_module_code,
)
from helpers.individual_analysis_db.records import has_real_decompiled
from helpers.script_runner import run_skill_script


# ---------------------------------------------------------------------------
# WinRT server discovery
# ---------------------------------------------------------------------------

def _discover_winrt_servers(module_name: str) -> list[dict]:
    """Resolve WinRT server metadata for the module via resolve_winrt_server.py."""
    result = run_skill_script(
        "winrt-interface-analysis",
        "resolve_winrt_server.py",
        [module_name, "--json"],
        timeout=60,
        json_output=True,
    )
    if not result.get("success"):
        return []
    json_data = result.get("json_data", {})
    if isinstance(json_data, dict) and json_data.get("status") == "ok":
        return json_data.get("servers", [])
    return []


# ---------------------------------------------------------------------------
# WinRT pseudo-IDL discovery
# ---------------------------------------------------------------------------

def _build_pseudo_idl_map(module_name: str) -> dict[str, str]:
    """Discover WinRT methods with pseudo-IDL via enumerate_winrt_methods.py.

    Returns a dict mapping method binary_name to its pseudo-IDL signature.
    """
    result = run_skill_script(
        "winrt-interface-analysis",
        "enumerate_winrt_methods.py",
        [module_name, "--show-pseudo-idl", "--json"],
        timeout=60,
        json_output=True,
    )
    if not result.get("success"):
        return {}
    json_data = result.get("json_data", {})
    if not isinstance(json_data, dict):
        return {}

    idl_map: dict[str, str] = {}
    for iface in json_data.get("interfaces", []):
        pseudo_idl = iface.get("pseudo_idl", [])
        idl_str = "\n".join(pseudo_idl) if isinstance(pseudo_idl, list) else str(pseudo_idl)

        for method in iface.get("methods", []):
            m_name = method.get("name", method.get("method_name", ""))
            binary = method.get("binary_name", "")
            if binary:
                idl_map[binary] = idl_str
            if m_name:
                idl_map[m_name] = idl_str
                short = m_name.rsplit("::", 1)[-1] if "::" in m_name else m_name
                if short:
                    idl_map[short] = idl_str

    return idl_map


# ---------------------------------------------------------------------------
# WinRT security findings
# ---------------------------------------------------------------------------

def _get_security_findings(db_path: str) -> list[dict]:
    """Retrieve WinRT security findings via audit_winrt_security.py."""
    result = run_skill_script(
        "winrt-interface-analysis",
        "audit_winrt_security.py",
        [db_path, "--json"],
        timeout=60,
        json_output=True,
    )
    if not result.get("success"):
        return []
    json_data = result.get("json_data", {})
    if isinstance(json_data, dict):
        return json_data.get("findings", json_data.get("issues", []))
    return []


# ---------------------------------------------------------------------------
# Per-method deep security analysis
# ---------------------------------------------------------------------------

def _find_server_for_method(
    fname: str,
    winrt_servers: list[dict],
) -> dict | None:
    """Match a function name to its WinRT server from the server list."""
    for srv in winrt_servers:
        methods_flat = srv.get("methods_flat", [])
        if not isinstance(methods_flat, list):
            for iface in srv.get("interfaces", []):
                for m in iface.get("methods", []):
                    m_name = m.get("name", m.get("method_name", ""))
                    m_short = m_name.rsplit("::", 1)[-1] if "::" in m_name else m_name
                    m_binary = m.get("binary_name", "")
                    if fname in (m_name, m_short, m_binary):
                        return srv
        else:
            for m in methods_flat:
                m_name = m.get("name", m.get("method_name", ""))
                m_short = m_name.rsplit("::", 1)[-1] if "::" in m_name else m_name
                m_binary = m.get("binary_name", "")
                if fname in (m_name, m_short, m_binary):
                    return srv
    return None


def _build_server_metadata(srv: dict | None) -> dict:
    """Build the server_metadata dict for trust boundary inference."""
    if srv is None:
        return {
            "trust_level": "",
            "runs_as_system": False,
            "is_base_trust": False,
            "is_out_of_process": False,
            "best_risk_tier": "low",
            "access_contexts": [],
            "metadata_missing": True,
        }
    return {
        "trust_level": srv.get("trust_level", ""),
        "runs_as_system": srv.get("runs_as_system", False),
        "is_base_trust": srv.get("is_base_trust", False),
        "is_out_of_process": srv.get("is_out_of_process", False),
        "best_risk_tier": srv.get("risk_tier", srv.get("best_risk_tier", "low")),
        "access_contexts": srv.get("access_contexts", []),
    }


def _analyze_winrt_methods(
    db_path: str,
    winrt_entry_points: list[dict],
    winrt_servers: list[dict],
    idl_map: dict[str, str],
    indirect_call_map: dict[str, str] | None = None,
) -> list[dict]:
    """Analyze security patterns for WinRT methods using depth-4 callgraph."""
    analyzed = []
    for ep in winrt_entry_points:
        fname = ep.get("function_name", "")
        fid = ep.get("function_id")

        status_message(f"  Analyzing {fname} (depth 4)...")
        identifier = fid if fid is not None else fname
        security = analyze_method_security_deep(
            db_path, identifier, max_depth=4,
            indirect_call_map=indirect_call_map,
        )

        srv = _find_server_for_method(fname, winrt_servers)
        server_meta = _build_server_metadata(srv)
        trust_boundary = infer_trust_boundary_level(security, server_meta)

        callee_names = extract_callee_names(
            {"simple_outbound_xrefs": ep.get("simple_outbound_xrefs", [])}
        )
        winrt_patterns = detect_winrt_specific_patterns(callee_names)

        short_name = fname.rsplit("::", 1)[-1] if "::" in fname else fname
        pseudo_idl = idl_map.get(fname, idl_map.get(short_name, ""))

        method_info: dict[str, Any] = {
            "function_name": fname,
            "function_id": fid,
            "class_name": srv.get("name", "") if srv else "",
            "trust_level": server_meta["trust_level"],
            "trust_boundary": trust_boundary,
            "risk_tier": server_meta["best_risk_tier"],
            "security": security,
            "winrt_patterns": winrt_patterns,
            "pseudo_idl": pseudo_idl,
        }
        analyzed.append(method_info)
    return analyzed


# ---------------------------------------------------------------------------
# Grouping by trust boundary
# ---------------------------------------------------------------------------

def _tag_infrastructure_stubs(db_path: str, analyzed_methods: list[dict]) -> None:
    """Tag delay-load IAT stubs in analyzed_methods using xref data."""
    from helpers.ipc_audit_common import is_delay_load_stub

    for method in analyzed_methods:
        fid = method.get("function_id")
        if fid is None:
            continue
        result = run_skill_script(
            "decompiled-code-extractor",
            "extract_function_data.py",
            [db_path, "--id", str(fid), "--json"],
            timeout=15,
            json_output=True,
        )
        if not result.get("success"):
            continue
        func_data = result.get("json_data", {})
        fname = method.get("function_name", "")
        if is_delay_load_stub(
            func_data.get("outbound_xrefs", []),
            func_data.get("inbound_xrefs", []),
            function_name=fname,
        ):
            method["is_infrastructure_stub"] = True


def _group_methods_by_trust_boundary(
    analyzed_methods: list[dict],
) -> dict[str, list[dict]]:
    """Group analyzed methods by their inferred trust boundary level."""
    groups: dict[str, list[dict]] = {}
    for method in analyzed_methods:
        boundary = method.get("trust_boundary", "unknown")
        groups.setdefault(boundary, []).append(method)
    return groups


# ---------------------------------------------------------------------------
# Activation filter discovery
# ---------------------------------------------------------------------------

_ACTIVATION_FILTER_PATTERN = re.compile(
    r"ActivationFilter|TrustLevel|CheckTrust", re.IGNORECASE,
)


def _find_activation_filters(db_path: str) -> list[dict]:
    """Search for activation filter / trust level check functions and preload code."""
    from helpers import open_individual_analysis_db as _open_db, parse_json_safe

    results = []
    with db_error_handler(db_path, "searching activation filters"):
        with _open_db(db_path) as db:
            for func in db.get_all_functions():
                fname = func.function_name or ""
                if _ACTIVATION_FILTER_PATTERN.search(fname):
                    raw_code = func.decompiled_code or ""
                    code = raw_code if has_real_decompiled(raw_code) else ""
                    xrefs = parse_json_safe(getattr(func, "simple_outbound_xrefs", "[]"))
                    pseudo_record = {"simple_outbound_xrefs": xrefs or []}
                    security_profile = analyze_method_security_shallow(pseudo_record)
                    results.append({
                        "function_name": fname,
                        "function_id": func.function_id,
                        "decompiled_code": code,
                        "outbound_xrefs": xrefs or [],
                        "security_profile": security_profile,
                    })
    return results


# ---------------------------------------------------------------------------
# Threat model builder
# ---------------------------------------------------------------------------

def build_winrt_threat_model(db_path: str) -> dict[str, Any]:
    """Build a WinRT-specific threat model for the module."""
    status_message("Loading module metadata...")
    metadata = load_module_metadata(db_path)
    profile = load_module_profile(db_path, WORKSPACE_ROOT)
    module_name = metadata.get("file_name", "")

    status_message("Discovering WinRT entry points...")
    winrt_entries = discover_ipc_entry_points(db_path, entry_type_filter="WINRT")

    if not winrt_entries:
        emit_error(
            f"No WinRT handler entry points found in {module_name}",
            ErrorCode.NO_DATA,
        )

    status_message("Detecting thin wrappers...")
    thin_wrappers = detect_thin_wrappers(winrt_entries, module_name)
    cross_module_code: dict = {}
    if thin_wrappers:
        status_message(f"Preloading code for {len(thin_wrappers)} cross-module wrapper target(s)...")
        cross_module_code = preload_cross_module_code(thin_wrappers)

    status_message("Discovering WinRT server metadata...")
    winrt_servers = _discover_winrt_servers(module_name)

    status_message("Discovering WinRT methods and pseudo-IDL...")
    idl_map = _build_pseudo_idl_map(module_name)

    status_message("Retrieving WinRT security findings...")
    security_findings = _get_security_findings(db_path)

    status_message("Building indirect call map (GetProcAddress resolution)...")
    indirect_map = build_indirect_call_map(db_path)

    status_message(f"Analyzing {len(winrt_entries)} WinRT methods (depth-4 callgraph)...")
    analyzed_methods = _analyze_winrt_methods(
        db_path, winrt_entries, winrt_servers, idl_map,
        indirect_call_map=indirect_map,
    )

    status_message("Grouping methods by trust boundary...")
    trust_boundary_groups = _group_methods_by_trust_boundary(analyzed_methods)

    status_message("Searching for activation filters...")
    activation_filters = _find_activation_filters(db_path)

    status_message("Decoding activation filter policies...")
    activation_policies = decode_activation_filter_policy(activation_filters)

    restricts_to_full_trust = any(
        has_real_decompiled(af.get("decompiled_code"))
        and ("BaseTrust" in af.get("decompiled_code", "")
             or "FullTrust" in af.get("decompiled_code", ""))
        and "CheckTrust" in af.get("function_name", "")
        for af in activation_filters
    )
    if restricts_to_full_trust:
        for af in activation_filters:
            af["activation_filter_restricts_trust_hint"] = True

    status_message("Detecting infrastructure stubs (delay-load IAT thunks)...")
    _tag_infrastructure_stubs(db_path, analyzed_methods)

    status_message("Matching vulnerability patterns...")
    must_analyze = match_vulnerability_patterns(analyzed_methods, [], ipc_type="winrt")

    status_message("Deduplicating must-analyze worklist by root cause...")
    must_analyze = deduplicate_must_analyze_worklist(must_analyze, db_path)

    status_message("Detecting global access-check flags...")
    global_flags = detect_global_access_check_flags(db_path, analyzed_methods)

    status_message("Loading classification summary...")
    classification = load_classification_summary(db_path)

    status_message("Building handler delegation map...")
    delegation_map = build_handler_delegation_map(winrt_entries, db_path)

    group_summary: dict[str, dict] = {}
    for boundary, methods in trust_boundary_groups.items():
        dangerous_count = sum(
            1 for m in methods
            if m.get("security", {}).get("dangerous_system_ops")
        )
        missing_impersonation = sum(
            1 for m in methods
            if m.get("security", {}).get("impersonation_pattern") == "missing_impersonation"
        )
        group_summary[boundary] = {
            "method_count": len(methods),
            "dangerous_ops_methods": dangerous_count,
            "missing_impersonation": missing_impersonation,
            "methods": [m["function_name"] for m in methods],
        }

    winrt_server_summary = []
    for srv in winrt_servers:
        winrt_server_summary.append({
            "name": srv.get("name", ""),
            "server": srv.get("server", ""),
            "activation_type": srv.get("activation_type", ""),
            "trust_level": srv.get("trust_level", ""),
            "risk_tier": srv.get("risk_tier", srv.get("best_risk_tier", "low")),
            "is_out_of_process": srv.get("is_out_of_process", False),
            "runs_as_system": srv.get("runs_as_system", False),
            "is_base_trust": srv.get("is_base_trust", False),
            "has_permissive_sddl": srv.get("has_permissive_sddl", False),
            "interface_count": srv.get("interface_count", 0),
            "method_count": srv.get("method_count", 0),
        })

    threat_model: dict[str, Any] = {
        "status": "ok",
        "module": module_name,
        "description": metadata.get("file_description", ""),
        "service_type": "winrt_server",
        "attacker_model": "local app container/medium-IL (WinRT activation)",
        "winrt_server_count": len(winrt_servers),
        "winrt_servers": winrt_server_summary,
        "winrt_method_count": len(winrt_entries),
        "activation_filters": activation_filters,
        "activation_filter_policies": activation_policies,
        "must_analyze_worklist": must_analyze,
        "global_access_check_flags": global_flags,
        "trust_boundary_groups": group_summary,
        "analyzed_methods": analyzed_methods,
        "thin_wrappers": thin_wrappers,
        "cross_module_preloaded": cross_module_code,
        "security_findings": security_findings,
        "classification_summary": classification,
        "handler_delegation_map": delegation_map,
        "scale": profile.get("scale", {}),
        "api_profile": profile.get("api_profile", {}),
        "_summary": {
            "module": module_name,
            "service_type": "winrt_server",
            "attacker_model": "local app container/medium-IL (WinRT activation)",
            "winrt_method_count": len(winrt_entries),
            "winrt_server_count": len(winrt_servers),
            "security_finding_count": len(security_findings),
            "activation_filter_count": len(activation_filters),
            "must_analyze_count": len(must_analyze),
            "global_access_check_flag_count": len(global_flags),
            "trust_boundary_groups": {
                boundary: info["method_count"]
                for boundary, info in group_summary.items()
            },
            "methods_missing_impersonation": sum(
                info["missing_impersonation"]
                for info in group_summary.values()
            ),
            "thin_wrapper_count": len(thin_wrappers),
            "cross_module_preloaded_count": len(cross_module_code),
        },
    }
    return threat_model


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build a WinRT-specific threat model for AI security auditing"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument("--json", action="store_true", help="JSON output mode")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    result = build_winrt_threat_model(db_path)

    if args.json:
        emit_json(result)
    else:
        tm = result
        print(f"=== WinRT Threat Model: {tm['module']} ===")
        print(f"  Description:    {tm['description']}")
        print(f"  WinRT servers:  {tm['winrt_server_count']}")
        print(f"  WinRT methods:  {tm['winrt_method_count']}")
        print()
        print("  WinRT servers:")
        for srv in tm.get("winrt_servers", []):
            oop = " (out-of-process)" if srv.get("is_out_of_process") else " (in-process)"
            system = " [SYSTEM]" if srv.get("runs_as_system") else ""
            trust = f" [{srv.get('trust_level', '')}]" if srv.get("trust_level") else ""
            print(f"    {srv['name']}{oop}{system}{trust}"
                  f" [{srv.get('risk_tier', 'low')}]")
        print()
        print("  Security findings:")
        if tm.get("security_findings"):
            for finding in tm["security_findings"]:
                print(f"    - {finding}")
        else:
            print("    (none)")
        print()
        print("  Activation filters:")
        if tm.get("activation_filters"):
            for af in tm["activation_filters"]:
                print(f"    - {af['function_name']} (id {af['function_id']})")
        else:
            print("    (none)")
        print()
        print("  Trust-boundary groups (depth-4 analysis):")
        for boundary, info in tm.get("trust_boundary_groups", {}).items():
            print(f"    [{boundary}] {info['method_count']} methods"
                  f" ({info['dangerous_ops_methods']} with dangerous ops,"
                  f" {info['missing_impersonation']} missing impersonation)")
        print()
        print(f"  Thin wrappers: {len(tm.get('thin_wrappers', []))}")
        for tw in tm.get("thin_wrappers", []):
            tag = " [preloaded]" if tw["method"] in tm.get("cross_module_preloaded", {}) else ""
            print(f"    {tw['method']} -> {tw['target_module']}::{tw['target_function']}{tag}")


if __name__ == "__main__":
    main()
