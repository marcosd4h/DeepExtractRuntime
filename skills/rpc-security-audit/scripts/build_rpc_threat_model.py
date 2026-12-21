"""Build an RPC-specific threat model for AI-driven RPC security auditing.

Extends the generic threat model with RPC interface metadata, per-method
authentication analysis using depth-4 callgraph scanning, method grouping
by effective privilege level, security callback analysis with code
preloading, and RPC stub parameter data.

Outputs a structured JSON document that anchors the scanning agent with
RPC-specific security context.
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
from _callback_decode import (
    compute_opnum_reachability,
    decode_security_callback_policies,
)
from _security_analysis import (
    analyze_method_security_deep,
    analyze_method_security_shallow,
    infer_auth_level,
    build_indirect_call_map,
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
    resolve_dispatch_table_opnums,
)
from helpers.individual_analysis_db.records import has_real_decompiled
from helpers.script_runner import run_skill_script


def _analyze_endpoint_security_descriptors(db_path: str) -> dict[str, dict]:
    """Scan for RpcServerUseProtseqEpExW calls and extract SDDL data.

    Returns raw SDDL data per endpoint as hints for the AI scanner.
    Uses ``helpers.sddl_parser`` when an SDDL literal is found.
    """
    results: dict[str, dict] = {}
    try:
        from helpers.individual_analysis_db import open_individual_analysis_db
        from helpers.sddl_parser import is_permissive_sddl

        with open_individual_analysis_db(db_path) as db:
            for func in db.get_all_functions():
                raw_code = func.decompiled_code or ""
                code = raw_code if has_real_decompiled(raw_code) else ""
                if "RpcServerUseProtseqEp" not in code:
                    continue
                import re
                sddl_match = re.search(r'L"(D:[^"]{5,})"', code)
                if not sddl_match:
                    continue
                sddl = sddl_match.group(1)
                ep_match = re.search(r'L"([a-zA-Z][a-zA-Z0-9_]*)"', code)
                ep_name = ep_match.group(1) if ep_match else func.function_name or "unknown"

                entry: dict[str, Any] = {
                    "sddl": sddl,
                    "everyone_accessible": "WD" in sddl,
                    "appcontainer_accessible": "AC" in sddl or "S-1-15-2" in sddl,
                    "low_il_accessible": "WD" in sddl,  # Everyone includes Low-IL
                    "registered_in": func.function_name or "",
                }
                try:
                    entry["is_permissive"] = is_permissive_sddl(sddl)
                except Exception:
                    entry["is_permissive"] = None
                results[ep_name] = entry
    except Exception:
        pass
    return results


def _discover_rpc_interfaces(module_name: str) -> dict[str, Any]:
    """Resolve RPC interface metadata for the module."""
    result = run_skill_script(
        "rpc-interface-analysis",
        "resolve_rpc_interface.py",
        [module_name, "--with-stubs", "--json"],
        timeout=60,
        json_output=True,
    )
    if not result.get("success"):
        return {}
    json_data = result.get("json_data", {})
    if isinstance(json_data, dict) and json_data.get("status") == "ok":
        return json_data
    return {}



# Module metadata and classification use shared helpers:
# load_module_metadata, load_module_profile, load_classification_summary
# imported from helpers.ipc_audit_common above.


# ---------------------------------------------------------------------------
# Security callback analysis with code preloading
# ---------------------------------------------------------------------------

def _find_security_callbacks(db_path: str) -> list[dict]:
    """Search for RPC security callback functions and preload their code."""
    callbacks = []
    for pattern in ("RpcSecurityCallback", "SecurityCallback"):
        result = run_skill_script(
            "decompiled-code-extractor",
            "list_functions.py",
            [db_path, "--search", pattern, "--json"],
            timeout=30,
            json_output=True,
        )
        if result.get("success"):
            json_data = result.get("json_data", {})
            if isinstance(json_data, dict):
                for func in json_data.get("functions", json_data.get("matches", [])):
                    name = func.get("function_name", func.get("name", ""))
                    fid = func.get("function_id", func.get("id"))
                    if name and fid is not None:
                        callbacks.append({"function_name": name, "function_id": fid})

    seen = set()
    deduped = []
    for cb in callbacks:
        if cb["function_name"] not in seen:
            seen.add(cb["function_name"])
            deduped.append(cb)

    for cb in deduped:
        extract_result = run_skill_script(
            "decompiled-code-extractor",
            "extract_function_data.py",
            [db_path, "--id", str(cb["function_id"]), "--json"],
            timeout=30,
            json_output=True,
        )
        if extract_result.get("success"):
            func_data = extract_result.get("json_data", {})
            raw_cb_code = func_data.get("decompiled_code", "")
            cb["decompiled_code"] = raw_cb_code if has_real_decompiled(raw_cb_code) else ""
            cb["function_signature"] = func_data.get("function_signature_extended", "")
            cb["outbound_xrefs"] = func_data.get("outbound_xrefs", [])

        pseudo_record = {"simple_outbound_xrefs": cb.get("outbound_xrefs", [])}
        cb["security_profile"] = analyze_method_security_shallow(pseudo_record)
        cb["requires_system_sid"] = "CheckTokenMembership" in cb["security_profile"].get("access_check_apis", [])

    return deduped


def _derive_caller_identity(callback: dict, has_opnum_ranges: bool) -> dict:
    """Derive caller identity requirement from a callback's xref-based security profile."""
    profile = callback.get("security_profile", {})
    access_apis = set(profile.get("access_check_apis", []))

    if "CheckTokenMembership" in access_apis:
        identity_type = "system_or_admin_check"
    elif "PrivilegeCheck" in access_apis:
        identity_type = "privilege_check"
    elif "CheckTokenCapability" in access_apis:
        identity_type = "capability_check"
    elif access_apis:
        identity_type = "access_check"
    else:
        identity_type = "transport_only"

    result: dict = {"type": identity_type}
    if identity_type != "transport_only":
        result["apis"] = sorted(access_apis)
    if has_opnum_ranges and identity_type != "transport_only":
        result["may_be_opnum_conditional"] = True
    return result


# ---------------------------------------------------------------------------
# RPC stub parameter enrichment
# ---------------------------------------------------------------------------

def _build_stub_param_map(rpc_info: dict) -> dict[str, dict]:
    """Build a map of procedure_name -> stub parameter info from RPC data."""
    param_map: dict[str, dict] = {}
    for iface in rpc_info.get("interfaces", []):
        for proc in iface.get("procedures", []):
            name = proc.get("name", proc.get("function_name", ""))
            if name:
                param_map[name] = {
                    "opnum": proc.get("opnum"),
                    "parameters": proc.get("parameters", []),
                    "return_type": proc.get("return_type", ""),
                    "stub_signature": proc.get("stub_signature", ""),
                }
    return param_map


# ---------------------------------------------------------------------------
# Per-method deep security analysis
# ---------------------------------------------------------------------------

def _resolve_callback_for_method(
    opnum: int | None,
    method_security: dict | None,
    callback_policies: dict | None,
    callback_identity_map: dict[str, dict] | None,
    security_callbacks: list[dict] | None,
) -> str | None:
    """Determine which security callback applies to a method.

    When a module registers multiple RPC interfaces (each with its own
    callback) but the RPC index attributes all methods to one UUID, we
    use a combined heuristic:

    1. Methods that have access checks + impersonation are on the
       main interface (SsRpcSecurityCallback in srvsvc).
    2. Methods that have NEITHER access check NOR impersonation are
       likely on a secondary interface behind a restrictive callback
       (CheckTokenMembership-based). The restrictive callback IS their
       sole security gate.
    3. Fallback: if a method's opnum is in a callback's range, use that.
    """
    if not callback_policies or not callback_identity_map:
        return None

    policies = callback_policies.get("policies", [])

    restrictive_callbacks: list[str] = []
    main_callback: str | None = None
    if security_callbacks:
        for cb in security_callbacks:
            cb_name = cb["function_name"]
            has_ranges = any(
                p.get("callback_name") == cb_name and p.get("opnum_ranges")
                for p in policies
            )
            if cb.get("requires_system_sid") and not has_ranges:
                restrictive_callbacks.append(cb_name)
            elif has_ranges:
                main_callback = cb_name

    has_access_check = (method_security or {}).get("has_access_check", False)

    if not has_access_check and restrictive_callbacks:
        return restrictive_callbacks[0]

    if main_callback:
        return main_callback

    return None


def _analyze_rpc_methods(
    db_path: str,
    rpc_entry_points: list[dict],
    stub_params: dict[str, dict],
    callback_policies: dict | None = None,
    indirect_call_map: dict[str, str] | None = None,
    callback_identity_map: dict[str, dict] | None = None,
    security_callbacks: list[dict] | None = None,
) -> list[dict]:
    """Analyze security patterns for RPC methods using depth-4 callgraph."""
    analyzed = []
    for ep in rpc_entry_points:
        fname = ep.get("function_name", "")
        fid = ep.get("function_id")

        status_message(f"  Analyzing {fname} (depth 4)...")
        identifier = fid if fid is not None else fname
        security = analyze_method_security_deep(
            db_path, identifier, max_depth=4,
            indirect_call_map=indirect_call_map,
        )
        auth_level = infer_auth_level(security)

        method_info: dict[str, Any] = {
            "function_name": fname,
            "function_id": fid,
            "opnum": ep.get("rpc_opnum"),
            "interface_id": ep.get("rpc_interface_id", ""),
            "security": security,
            "auth_level": auth_level,
        }

        method_info["reachability"] = compute_opnum_reachability(
            ep.get("rpc_opnum"), callback_policies
        )

        cb_name = _resolve_callback_for_method(
            ep.get("rpc_opnum"),
            security,
            callback_policies,
            callback_identity_map,
            security_callbacks,
        )
        if not cb_name:
            cb_name = ep.get("rpc_security_callback", "")
        if callback_identity_map and cb_name in callback_identity_map:
            identity = callback_identity_map[cb_name]
            method_info["caller_identity_requirement"] = identity
            if identity.get("type") in ("system_or_admin_check", "privilege_check"):
                if not identity.get("may_be_opnum_conditional"):
                    method_info["auth_level"] = "system_only"
                method_info["callback_requires_system_sid"] = True

        stub = stub_params.get(fname, {})
        if stub:
            method_info["stub_parameters"] = stub.get("parameters", [])
            method_info["stub_signature"] = stub.get("stub_signature", "")

        analyzed.append(method_info)
    return analyzed


def _tag_infrastructure_stubs(
    db_path: str,
    analyzed_methods: list[dict],
    entry_points: list[dict],
) -> None:
    """Tag delay-load IAT stubs in analyzed_methods using xref data."""
    from helpers.ipc_audit_common import is_delay_load_stub

    for method in analyzed_methods:
        fname = method.get("function_name", "")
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
        outbound = func_data.get("outbound_xrefs", [])
        inbound = func_data.get("inbound_xrefs", [])
        if is_delay_load_stub(outbound, inbound, function_name=fname):
            method["is_infrastructure_stub"] = True


def _group_methods_by_auth(analyzed_methods: list[dict]) -> dict[str, list[dict]]:
    """Group analyzed methods by reachability and auth level (two-dimensional)."""
    groups: dict[str, list[dict]] = {}
    for method in analyzed_methods:
        reachability = method.get("reachability", "unknown")
        level = method.get("auth_level", "unknown")
        key = f"{reachability}_{level}"
        groups.setdefault(key, []).append(method)
    return groups


# ---------------------------------------------------------------------------
# Threat model builder
# ---------------------------------------------------------------------------

def build_rpc_threat_model(db_path: str) -> dict[str, Any]:
    """Build an RPC-specific threat model for the module."""
    status_message("Loading module metadata...")
    metadata = load_module_metadata(db_path)
    profile = load_module_profile(db_path, WORKSPACE_ROOT)
    module_name = metadata.get("file_name", "")

    status_message("Discovering entry points...")
    rpc_entries = discover_ipc_entry_points(db_path, entry_type_filter="RPC")

    if not rpc_entries:
        emit_error(
            f"No RPC handler entry points found in {module_name}",
            ErrorCode.NO_DATA,
        )

    status_message("Detecting thin wrappers...")
    thin_wrappers = detect_thin_wrappers(rpc_entries, module_name)
    cross_module_code: dict = {}
    if thin_wrappers:
        status_message(f"Preloading code for {len(thin_wrappers)} cross-module wrapper target(s)...")
        cross_module_code = preload_cross_module_code(thin_wrappers)

    status_message("Discovering RPC interface metadata (with stubs)...")
    rpc_info = _discover_rpc_interfaces(module_name)
    stub_params = _build_stub_param_map(rpc_info)

    status_message("Finding and preloading security callbacks...")
    security_callbacks = _find_security_callbacks(db_path)

    status_message("Decoding security callback access policies...")
    callback_policies = decode_security_callback_policies(security_callbacks)

    status_message("Building indirect call map (GetProcAddress resolution)...")
    indirect_map = build_indirect_call_map(db_path)

    callback_identity_map: dict[str, dict] = {}
    policies_list = callback_policies.get("policies", [])
    for cb in security_callbacks:
        cb_name = cb["function_name"]
        has_opnum_ranges = any(
            p.get("callback_name") == cb_name and p.get("opnum_ranges")
            for p in policies_list
        )
        callback_identity_map[cb_name] = _derive_caller_identity(cb, has_opnum_ranges)

    status_message(f"Analyzing {len(rpc_entries)} RPC methods (depth-4 callgraph)...")
    analyzed_methods = _analyze_rpc_methods(
        db_path, rpc_entries, stub_params, callback_policies,
        indirect_call_map=indirect_map,
        callback_identity_map=callback_identity_map,
        security_callbacks=security_callbacks,
    )

    status_message("Detecting infrastructure stubs (delay-load IAT thunks)...")
    _tag_infrastructure_stubs(db_path, analyzed_methods, rpc_entries)

    status_message("Resolving dispatch table opnums...")
    dispatch_opnums = resolve_dispatch_table_opnums(db_path)
    if dispatch_opnums:
        for method in analyzed_methods:
            if method.get("opnum") is None:
                fname = method.get("function_name", "")
                if fname in dispatch_opnums:
                    method["opnum"] = dispatch_opnums[fname]

    status_message("Matching vulnerability patterns...")
    must_analyze = match_vulnerability_patterns(analyzed_methods, [], ipc_type="rpc")

    for method in analyzed_methods:
        identity = method.get("caller_identity_requirement", {})
        if identity.get("may_be_opnum_conditional"):
            must_analyze.append({
                "method": method["function_name"],
                "pattern_id": "callback_identity_exemption",
                "signal": (
                    f"Security callback has {identity.get('type', 'unknown')} check with "
                    f"opnum ranges — some opnums may be exempt from caller identity enforcement"
                ),
                "priority": "high",
            })

    status_message("Deduplicating must-analyze worklist by root cause...")
    must_analyze = deduplicate_must_analyze_worklist(must_analyze, db_path)

    # Add security callbacks as mandatory must-analyze coverage targets.
    # Without this, Phase 3.5 coverage check can pass 100% without any scanner
    # ever verifying a callback's identity enforcement logic.
    for cb in security_callbacks:
        cb_name = cb["function_name"]
        must_analyze.append({
            "method": cb_name,
            "pattern_id": "security_callback_implementation",
            "signal": (
                "Per-interface RPC security callback -- verify identity enforcement "
                "for all opnums, including any conditional bypass paths"
            ),
            "priority": "high",
        })
        # If the callback uses RPC_CALL_ATTRIBUTES or has a detected conditional bypass,
        # add a dedicated bypass-risk entry so scanners focus on the bypass path.
        cb_policy = next(
            (p for p in policies_list if p.get("callback_name") == cb_name), {}
        )
        if cb_policy.get("uses_call_attributes") or cb_policy.get("impersonation_conditional"):
            must_analyze.append({
                "method": cb_name,
                "pattern_id": "security_callback_bypass_risk",
                "signal": (
                    "Callback uses RPC_CALL_ATTRIBUTES -- "
                    "verify no opnum-conditional skip leaves TokenHandle=NULL "
                    "before CheckTokenMembership (NULL token checks process token, not caller)"
                ),
                "priority": "high",
            })

    status_message("Detecting global access-check flags...")
    global_flags = detect_global_access_check_flags(db_path, analyzed_methods)

    status_message("Grouping methods by authentication level...")
    auth_groups = _group_methods_by_auth(analyzed_methods)

    status_message("Loading classification summary...")
    classification = load_classification_summary(db_path)

    status_message("Building handler delegation map...")
    delegation_map = build_handler_delegation_map(rpc_entries, db_path)

    group_summary = {}
    for level, methods in auth_groups.items():
        dangerous_count = sum(
            1 for m in methods
            if m.get("security", {}).get("dangerous_system_ops")
        )
        missing_impersonation = sum(
            1 for m in methods
            if m.get("security", {}).get("impersonation_pattern") == "missing_impersonation"
        )
        group_summary[level] = {
            "method_count": len(methods),
            "dangerous_ops_methods": dangerous_count,
            "missing_impersonation": missing_impersonation,
            "methods": [m["function_name"] for m in methods],
        }

    interfaces = []
    for iface in rpc_info.get("interfaces", []):
        interfaces.append({
            "uuid": iface.get("uuid", iface.get("interface_id", "")),
            "version": iface.get("version", ""),
            "procedure_count": iface.get("procedure_count", 0),
            "transport": iface.get("transport", ""),
        })

    _REACHABILITY_PERMISSIVENESS = {
        "remote": 4, "admin_only": 3, "restricted_identity_check": 2,
        "system_only": 1, "unknown": 0,
    }
    most_permissive = "system_only"
    for pol in policies_list:
        reach = pol.get("default_reachability", "remote")
        if _REACHABILITY_PERMISSIVENESS.get(reach, 0) > _REACHABILITY_PERMISSIVENESS.get(most_permissive, 0):
            most_permissive = reach
    _REACHABILITY_TO_MODEL = {
        "remote": "remote authenticated (network RPC)",
        "admin_only": "local admin (RPC with admin callback)",
        "restricted_identity_check": "restricted caller identity (RPC with identity callback)",
        "system_only": "local SYSTEM only (RPC with SYSTEM-SID callback)",
    }
    derived_attacker_model = _REACHABILITY_TO_MODEL.get(most_permissive, "remote authenticated (network RPC)")

    status_message("Analyzing endpoint security descriptors...")
    endpoint_sddl = _analyze_endpoint_security_descriptors(db_path)

    threat_model = {
        "status": "ok",
        "module": module_name,
        "description": metadata.get("file_description", ""),
        "service_type": "rpc_service",
        "attacker_model": derived_attacker_model,
        "rpc_interface_count": len(interfaces),
        "rpc_interfaces": interfaces,
        "rpc_method_count": len(rpc_entries),
        "security_callbacks": security_callbacks,
        "security_callback_policies": callback_policies,
        "must_analyze_worklist": must_analyze,
        "global_access_check_flags": global_flags,
        "endpoint_security_descriptors": endpoint_sddl,
        "auth_level_groups": group_summary,
        "analyzed_methods": analyzed_methods,
        "thin_wrappers": thin_wrappers,
        "cross_module_preloaded": cross_module_code,
        "classification_summary": classification,
        "handler_delegation_map": delegation_map,
        "scale": profile.get("scale", {}),
        "api_profile": profile.get("api_profile", {}),
        "_summary": {
            "module": module_name,
            "service_type": "rpc_service",
            "attacker_model": derived_attacker_model,
            "rpc_method_count": len(rpc_entries),
            "rpc_interface_count": len(interfaces),
            "security_callbacks": [cb["function_name"] for cb in security_callbacks],
            "callback_policies_count": len(callback_policies.get("policies", [])),
            "must_analyze_count": len(must_analyze),
            "global_access_check_flag_count": len(global_flags),
            "auth_groups": {
                level: info["method_count"]
                for level, info in group_summary.items()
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
        description="Build an RPC-specific threat model for AI security auditing"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument("--json", action="store_true", help="JSON output mode")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    result = build_rpc_threat_model(db_path)

    if args.json:
        emit_json(result)
    else:
        tm = result
        print(f"=== RPC Threat Model: {tm['module']} ===")
        print(f"  Description:    {tm['description']}")
        print(f"  RPC interfaces: {tm['rpc_interface_count']}")
        print(f"  RPC methods:    {tm['rpc_method_count']}")
        print()
        for iface in tm.get("rpc_interfaces", []):
            print(f"  Interface {iface['uuid']} v{iface['version']} "
                  f"({iface['procedure_count']} procedures)")
        print()
        print("  Security callbacks:")
        for cb in tm.get("security_callbacks", []):
            has_code = " [code preloaded]" if has_real_decompiled(cb.get("decompiled_code")) else ""
            print(f"    {cb['function_name']}{has_code}")
        print()
        print("  Auth-level groups (depth-4 analysis):")
        for level, info in tm.get("auth_level_groups", {}).items():
            print(f"    [{level}] {info['method_count']} methods"
                  f" ({info['dangerous_ops_methods']} with dangerous ops,"
                  f" {info['missing_impersonation']} missing impersonation)")
        print()
        print(f"  Thin wrappers: {len(tm.get('thin_wrappers', []))}")
        for tw in tm.get("thin_wrappers", []):
            tag = " [preloaded]" if tw["method"] in tm.get("cross_module_preloaded", {}) else ""
            print(f"    {tw['method']} -> {tw['target_module']}::{tw['target_function']}{tag}")


if __name__ == "__main__":
    main()
