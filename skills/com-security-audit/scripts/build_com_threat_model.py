"""Build a COM-specific threat model for AI-driven COM security auditing.

Extends the generic threat model with COM server metadata, per-method
security analysis using depth-4 callgraph scanning, method grouping by
security posture (combining code analysis with COM index metadata),
pseudo-IDL enrichment, and COM-specific pattern detection.

Outputs a structured JSON document that anchors the scanning agent with
COM-specific security context.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))

from _common import (
    WORKSPACE_ROOT,
    emit_error,
    emit_json,
    ErrorCode,
    resolve_db_path,
    safe_parse_args,
    status_message,
)
from _security_analysis import (
    analyze_method_security_deep,
    build_indirect_call_map,
    decode_com_init_security,
    detect_com_specific_patterns,
    extract_callee_names,
    infer_com_security_posture,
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
# COM server discovery
# ---------------------------------------------------------------------------

def _discover_com_servers(module_name: str) -> list[dict]:
    """Resolve COM server metadata for the module via resolve_com_server.py."""
    result = run_skill_script(
        "com-interface-analysis",
        "resolve_com_server.py",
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
# COM method IDL discovery
# ---------------------------------------------------------------------------

def _discover_com_methods_and_idl(module_name: str) -> dict[str, dict]:
    """Discover COM methods with pseudo-IDL via enumerate_com_methods.py.

    Returns a dict mapping method short names to their IDL and interface info:
    ``{short_name: {"pseudo_idl": [...], "interface_name": ..., "clsid": ...}}``
    """
    result = run_skill_script(
        "com-interface-analysis",
        "enumerate_com_methods.py",
        [module_name, "--show-pseudo-idl", "--json"],
        timeout=60,
        json_output=True,
    )
    if not result.get("success"):
        return {}
    json_data = result.get("json_data", {})
    if not isinstance(json_data, dict):
        return {}

    method_idl_map: dict[str, dict] = {}
    for iface in json_data.get("interfaces", []):
        iface_name = iface.get("name", iface.get("interface_name", ""))
        clsid = iface.get("clsid", "")
        pseudo_idl = iface.get("pseudo_idl", [])

        for method in iface.get("methods", []):
            name = method.get("name", method.get("method_name", ""))
            short = name.rsplit("::", 1)[-1] if "::" in name else name
            if short:
                method_idl_map[short] = {
                    "pseudo_idl": pseudo_idl,
                    "interface_name": iface_name,
                    "clsid": clsid,
                    "method_name": name,
                }
                method_idl_map[name] = method_idl_map[short]

    return method_idl_map


# ---------------------------------------------------------------------------
# COM security findings
# ---------------------------------------------------------------------------

def _get_security_findings(module_name: str) -> list[dict]:
    """Retrieve COM security findings via audit_com_security.py."""
    result = run_skill_script(
        "com-interface-analysis",
        "audit_com_security.py",
        [module_name, "--json"],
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
# CoInitializeSecurity decode
# ---------------------------------------------------------------------------

def _decode_com_security_init(db_path: str) -> dict:
    """Find and decode CoInitializeSecurity calls in the module."""
    result = run_skill_script(
        "decompiled-code-extractor", "list_functions.py",
        [db_path, "--search", "CoInitializeSecurity", "--json"],
        timeout=30, json_output=True,
    )
    if not result.get("success"):
        return {"found": False}
    json_data = result.get("json_data", {})
    matches = json_data.get("functions", json_data.get("matches", []))
    if matches:
        for m in matches:
            fid = m.get("function_id", m.get("id"))
            if fid is not None:
                r3 = run_skill_script(
                    "decompiled-code-extractor", "extract_function_data.py",
                    [db_path, "--id", str(fid), "--json"],
                    timeout=30, json_output=True,
                )
                if r3.get("success"):
                    raw_code = r3.get("json_data", {}).get("decompiled_code", "")
                    code = raw_code if has_real_decompiled(raw_code) else ""
                    if code and "CoInitializeSecurity" in code:
                        return decode_com_init_security(code)
    for pattern in ("ServiceMain", "DllMain", "SsInitialize"):
        r2 = run_skill_script(
            "decompiled-code-extractor", "list_functions.py",
            [db_path, "--search", pattern, "--json"],
            timeout=30, json_output=True,
        )
        if r2.get("success"):
            m2 = r2.get("json_data", {}).get(
                "functions", r2.get("json_data", {}).get("matches", [])
            )
            if m2:
                fid = m2[0].get("function_id", m2[0].get("id"))
                if fid is not None:
                    r3 = run_skill_script(
                        "decompiled-code-extractor", "extract_function_data.py",
                        [db_path, "--id", str(fid), "--json"],
                        timeout=30, json_output=True,
                    )
                    if r3.get("success"):
                        raw_code = r3.get("json_data", {}).get("decompiled_code", "")
                        code = raw_code if has_real_decompiled(raw_code) else ""
                        if code and "CoInitializeSecurity" in code:
                            return decode_com_init_security(code)
    return {"found": False}


# ---------------------------------------------------------------------------
# Per-method deep security analysis
# ---------------------------------------------------------------------------

def _find_server_for_method(
    fname: str,
    com_servers: list[dict],
) -> dict | None:
    """Match a function name to its COM server from the server list."""
    for srv in com_servers:
        methods_flat = srv.get("methods_flat", [])
        if not isinstance(methods_flat, list):
            for iface in srv.get("interfaces", []):
                for m in iface.get("methods", []):
                    m_name = m.get("name", m.get("method_name", ""))
                    m_short = m_name.rsplit("::", 1)[-1] if "::" in m_name else m_name
                    if fname == m_name or fname == m_short:
                        return srv
        else:
            for m in methods_flat:
                m_name = m.get("name", m.get("method_name", ""))
                m_short = m_name.rsplit("::", 1)[-1] if "::" in m_name else m_name
                if fname == m_name or fname == m_short:
                    return srv
    return None


def _build_server_metadata(srv: dict | None) -> dict:
    """Build the server_metadata dict for posture inference."""
    if srv is None:
        return {
            "risk_tier": "unknown",
            "runs_as_system": False,
            "can_elevate": False,
            "is_out_of_process": False,
            "has_permissive_launch": False,
            "metadata_missing": True,
        }
    return {
        "risk_tier": srv.get("risk_tier", srv.get("best_risk_tier", "low")),
        "runs_as_system": srv.get("runs_as_system", False),
        "can_elevate": srv.get("can_elevate", False),
        "is_out_of_process": srv.get("is_out_of_process", False),
        "has_permissive_launch": srv.get("has_permissive_launch", False),
    }


def _analyze_com_methods(
    db_path: str,
    com_entry_points: list[dict],
    com_servers: list[dict],
    method_idl_map: dict[str, dict],
    indirect_call_map: dict[str, str] | None = None,
) -> list[dict]:
    """Analyze security patterns for COM methods using depth-4 callgraph."""
    analyzed = []
    for ep in com_entry_points:
        fname = ep.get("function_name", "")
        fid = ep.get("function_id")

        status_message(f"  Analyzing {fname} (depth 4)...")
        identifier = fid if fid is not None else fname
        security = analyze_method_security_deep(
            db_path, identifier, max_depth=4,
            indirect_call_map=indirect_call_map,
        )

        srv = _find_server_for_method(fname, com_servers)
        server_meta = _build_server_metadata(srv)
        posture = infer_com_security_posture(security, server_meta)

        callee_names = extract_callee_names(
            {"simple_outbound_xrefs": ep.get("simple_outbound_xrefs", [])}
        )
        com_patterns = detect_com_specific_patterns(callee_names)

        short_name = fname.rsplit("::", 1)[-1] if "::" in fname else fname
        idl_info = method_idl_map.get(fname, method_idl_map.get(short_name, {}))

        method_info: dict[str, Any] = {
            "function_name": fname,
            "function_id": fid,
            "clsid": idl_info.get("clsid", ep.get("com_clsid", "")),
            "interface_name": idl_info.get("interface_name", ""),
            "risk_tier": server_meta["risk_tier"],
            "can_elevate": server_meta.get("can_elevate", False),
            "security": security,
            "security_posture": posture,
            "com_patterns": com_patterns,
            "method_signature": idl_info.get("method_name", ""),
            "pseudo_idl": idl_info.get("pseudo_idl", []),
        }
        analyzed.append(method_info)
    return analyzed


# ---------------------------------------------------------------------------
# Grouping by security posture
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


def _group_methods_by_risk_tier(analyzed_methods: list[dict]) -> dict[str, list[dict]]:
    """Group analyzed methods by their inferred security posture."""
    groups: dict[str, list[dict]] = {}
    for method in analyzed_methods:
        posture = method.get("security_posture", "unknown")
        groups.setdefault(posture, []).append(method)
    return groups


# ---------------------------------------------------------------------------
# Threat model builder
# ---------------------------------------------------------------------------

def build_com_threat_model(db_path: str) -> dict[str, Any]:
    """Build a COM-specific threat model for the module."""
    status_message("Loading module metadata...")
    metadata = load_module_metadata(db_path)
    profile = load_module_profile(db_path, WORKSPACE_ROOT)
    module_name = metadata.get("file_name", "")

    status_message("Discovering COM entry points...")
    com_entries = discover_ipc_entry_points(db_path, entry_type_filter="COM")

    if not com_entries:
        emit_error(
            f"No COM handler entry points found in {module_name}",
            ErrorCode.NO_DATA,
        )

    status_message("Detecting thin wrappers...")
    thin_wrappers = detect_thin_wrappers(com_entries, module_name)
    cross_module_code: dict = {}
    if thin_wrappers:
        status_message(f"Preloading code for {len(thin_wrappers)} cross-module wrapper target(s)...")
        cross_module_code = preload_cross_module_code(thin_wrappers)

    status_message("Discovering COM server metadata...")
    com_servers = _discover_com_servers(module_name)

    status_message("Decoding CoInitializeSecurity parameters...")
    com_init_security = _decode_com_security_init(db_path)

    status_message("Discovering COM methods and pseudo-IDL...")
    method_idl_map = _discover_com_methods_and_idl(module_name)

    status_message("Retrieving COM security findings...")
    security_findings = _get_security_findings(module_name)

    status_message("Building indirect call map (GetProcAddress resolution)...")
    indirect_map = build_indirect_call_map(db_path)

    requires_elevated = (
        com_init_security.get("found", False)
        and com_init_security.get("authn_level", 0) >= 6
    )

    status_message(f"Analyzing {len(com_entries)} COM methods (depth-4 callgraph)...")
    analyzed_methods = _analyze_com_methods(
        db_path, com_entries, com_servers, method_idl_map,
        indirect_call_map=indirect_map,
    )

    if requires_elevated:
        for m in analyzed_methods:
            m["com_init_requires_elevated"] = True

    status_message("Detecting infrastructure stubs (delay-load IAT thunks)...")
    _tag_infrastructure_stubs(db_path, analyzed_methods)

    status_message("Matching vulnerability patterns...")
    must_analyze = match_vulnerability_patterns(analyzed_methods, [], ipc_type="com")

    status_message("Deduplicating must-analyze worklist by root cause...")
    must_analyze = deduplicate_must_analyze_worklist(must_analyze, db_path)

    status_message("Detecting global access-check flags...")
    global_flags = detect_global_access_check_flags(db_path, analyzed_methods)

    status_message("Grouping methods by security posture...")
    risk_tier_groups = _group_methods_by_risk_tier(analyzed_methods)

    status_message("Loading classification summary...")
    classification = load_classification_summary(db_path)

    status_message("Building handler delegation map...")
    delegation_map = build_handler_delegation_map(com_entries, db_path)

    group_summary: dict[str, dict] = {}
    for posture, methods in risk_tier_groups.items():
        dangerous_count = sum(
            1 for m in methods
            if m.get("security", {}).get("dangerous_system_ops")
        )
        missing_impersonation = sum(
            1 for m in methods
            if m.get("security", {}).get("impersonation_pattern") == "missing_impersonation"
        )
        group_summary[posture] = {
            "method_count": len(methods),
            "dangerous_ops_methods": dangerous_count,
            "missing_impersonation": missing_impersonation,
            "methods": [m["function_name"] for m in methods],
        }

    com_server_summary = []
    for srv in com_servers:
        com_server_summary.append({
            "clsid": srv.get("clsid", ""),
            "name": srv.get("name", srv.get("display_name", "")),
            "server_type": srv.get("server_type", srv.get("registration_type", "")),
            "risk_tier": srv.get("risk_tier", srv.get("best_risk_tier", "low")),
            "is_out_of_process": srv.get("is_out_of_process", False),
            "runs_as_system": srv.get("runs_as_system", False),
            "can_elevate": srv.get("can_elevate", False),
            "has_permissive_launch": srv.get("has_permissive_launch", False),
            "interface_count": srv.get("interface_count", 0),
            "method_count": srv.get("method_count", 0),
        })

    threat_model: dict[str, Any] = {
        "status": "ok",
        "module": module_name,
        "description": metadata.get("file_description", ""),
        "service_type": "com_server",
        "attacker_model": "medium-IL caller (local COM activation)",
        "com_server_count": len(com_servers),
        "com_servers": com_server_summary,
        "com_method_count": len(com_entries),
        "security_findings": security_findings,
        "com_init_security": com_init_security,
        "must_analyze_worklist": must_analyze,
        "global_access_check_flags": global_flags,
        "risk_tier_groups": group_summary,
        "analyzed_methods": analyzed_methods,
        "thin_wrappers": thin_wrappers,
        "cross_module_preloaded": cross_module_code,
        "classification_summary": classification,
        "handler_delegation_map": delegation_map,
        "scale": profile.get("scale", {}),
        "api_profile": profile.get("api_profile", {}),
        "_summary": {
            "module": module_name,
            "service_type": "com_server",
            "attacker_model": "medium-IL caller (local COM activation)",
            "com_method_count": len(com_entries),
            "com_server_count": len(com_servers),
            "security_finding_count": len(security_findings),
            "must_analyze_count": len(must_analyze),
            "global_access_check_flag_count": len(global_flags),
            "risk_tier_groups": {
                posture: info["method_count"]
                for posture, info in group_summary.items()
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
        description="Build a COM-specific threat model for AI security auditing"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument("--json", action="store_true", help="JSON output mode")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    result = build_com_threat_model(db_path)

    if args.json:
        emit_json(result)
    else:
        tm = result
        print(f"=== COM Threat Model: {tm['module']} ===")
        print(f"  Description:  {tm['description']}")
        print(f"  COM servers:  {tm['com_server_count']}")
        print(f"  COM methods:  {tm['com_method_count']}")
        print()
        print("  COM servers:")
        for srv in tm.get("com_servers", []):
            oop = " (out-of-process)" if srv.get("is_out_of_process") else " (in-process)"
            system = " [SYSTEM]" if srv.get("runs_as_system") else ""
            elevate = " [elevatable]" if srv.get("can_elevate") else ""
            print(f"    {srv['clsid']} {srv['name']}{oop}{system}{elevate}"
                  f" [{srv.get('risk_tier', 'low')}]")
        print()
        print("  Security findings:")
        if tm.get("security_findings"):
            for finding in tm["security_findings"]:
                print(f"    - {finding}")
        else:
            print("    (none)")
        print()
        print("  Risk-tier groups (depth-4 analysis):")
        for posture, info in tm.get("risk_tier_groups", {}).items():
            print(f"    [{posture}] {info['method_count']} methods"
                  f" ({info['dangerous_ops_methods']} with dangerous ops,"
                  f" {info['missing_impersonation']} missing impersonation)")
        print()
        print(f"  Thin wrappers: {len(tm.get('thin_wrappers', []))}")
        for tw in tm.get("thin_wrappers", []):
            tag = " [preloaded]" if tw["method"] in tm.get("cross_module_preloaded", {}) else ""
            print(f"    {tw['method']} -> {tw['target_module']}::{tw['target_function']}{tag}")


if __name__ == "__main__":
    main()
