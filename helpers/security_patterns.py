"""Security pattern analysis for IPC audit workflows.

Provides API frozensets for access checks, impersonation, privilege
operations, and dangerous system calls.  Offers shallow (depth-0 xrefs)
and deep (depth-N callgraph) analysis of handler security patterns, plus
auth-level inference.

Used by IPC audit skills (rpc-security-audit, com-security-audit) via
their skill-local ``_security_analysis.py`` which imports from this module
and adds IPC-type-specific extensions.
"""

from __future__ import annotations

import json as _json
import logging
import re
from typing import Any

from helpers.script_runner import run_skill_script

_log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# API sets for security pattern detection
# ---------------------------------------------------------------------------

ACCESS_CHECK_APIS = frozenset({
    "SsCheckAccess", "AccessCheck", "AuthzAccessCheck",
    "NtAccessCheckAndAuditAlarm", "NtAccessCheck",
    "SeAccessCheck", "SeFastTraverseCheck",
    "CheckTokenMembership", "CheckTokenCapability",
    "AuthzCachedAccessCheck", "PrivilegeCheck",
})

IMPERSONATION_START_APIS = frozenset({
    "RpcImpersonateClient", "CoImpersonateClient",
    "ImpersonateNamedPipeClient", "ImpersonateLoggedOnUser",
    "SetThreadToken", "ImpersonateSelf",
})

IMPERSONATION_REVERT_APIS = frozenset({
    "RpcRevertToSelf", "RpcRevertToSelfEx",
    "CoRevertToSelf", "RevertToSelf", "SetThreadToken",
})

PRIVILEGE_APIS = frozenset({
    "RtlAdjustPrivilege", "AdjustTokenPrivileges",
    "LsaEnumeratePrivilegesOfAccount",
})

LOCAL_IDENTITY_GATE_APIS = frozenset({
    # shared/rpcdcep.h — private rpcrt4.dll exports; unambiguous per-handler
    # local-caller verification (verified against Windows SDK 10.0.26100.0)
    "I_RpcBindingInqLocalClientPID",   # XP+: client PID; returns error for remote callers
    "I_RpcBindingIsClientLocal",        # Vista+: explicit rcclLocal/rcclRemote flag
    # um/WinBase.h — named pipe server-side caller identity (Vista+, ncacn_np)
    "GetNamedPipeClientProcessId",      # caller PID via server-side pipe handle
    "GetNamedPipeClientSessionId",      # caller session ID via server-side pipe handle
})

DANGEROUS_SYSTEM_OPS = frozenset({
    "NtOpenFile", "NtCreateFile", "CreateFileW", "CreateFileA",
    "OpenPrinterW", "OpenPrinterA", "OpenPrinter2W",
    "CreateProcessW", "CreateProcessA", "CreateProcessAsUserW",
    "NtFsControlFile", "DeviceIoControl",
    "RegSetValueExW", "RegCreateKeyExW",
    "ScheduleJob", "StartServiceW",
    "LoadLibraryW", "LoadLibraryExW",
    "WNetAddConnection2W", "WNetAddConnection3W", "NetUseAdd",
    # token_manipulation
    "OpenProcessToken", "OpenThreadToken", "DuplicateToken",
    "DuplicateTokenEx", "SetTokenInformation", "NtSetInformationToken",
    # session_token_retrieval (SE_TCB_PRIVILEGE required; cross-user token)
    "WTSQueryUserToken", "LogonUserW",
    "CreateProcessWithLogonW", "CreateProcessWithTokenW",
    # handle_duplication
    "DuplicateHandle", "NtDuplicateObject",
    # security_descriptor_write
    "SetSecurityDescriptorDacl", "SetNamedSecurityInfoW",
    "SetSecurityInfo", "NtSetSecurityObject",
    "SetKernelObjectSecurity", "RtlSetDaclSecurityDescriptor",
    # symbolic_link
    "CreateSymbolicLinkW", "NtCreateSymbolicLinkObject", "CreateHardLinkW",
    # privilege_adjustment
    "RtlAdjustPrivilege", "AdjustTokenPrivileges",
})

DANGEROUS_OP_SUBCATEGORIES: dict[str, frozenset[str]] = {
    "ntlm_coercion": frozenset({
        "OpenPrinterW", "OpenPrinterA", "OpenPrinter2W",
        "WNetAddConnection2W", "WNetAddConnection3W",
        "NetUseAdd",
    }),
    "file_io_system": frozenset({
        "NtOpenFile", "NtCreateFile", "CreateFileW", "CreateFileA",
    }),
    "process_creation": frozenset({
        "CreateProcessW", "CreateProcessA", "CreateProcessAsUserW",
    }),
    "code_loading": frozenset({
        "LoadLibraryW", "LoadLibraryExW",
    }),
    "registry_write": frozenset({
        "RegSetValueExW", "RegCreateKeyExW",
    }),
    "device_control": frozenset({
        "NtFsControlFile", "DeviceIoControl",
    }),
    "service_control": frozenset({
        "ScheduleJob", "StartServiceW",
    }),
    "token_manipulation": frozenset({
        "OpenProcessToken", "OpenThreadToken", "DuplicateToken",
        "DuplicateTokenEx", "SetTokenInformation", "NtSetInformationToken",
    }),
    "handle_duplication": frozenset({
        "DuplicateHandle", "NtDuplicateObject",
    }),
    "security_descriptor_write": frozenset({
        "SetSecurityDescriptorDacl", "SetNamedSecurityInfoW",
        "SetSecurityInfo", "NtSetSecurityObject",
        "SetKernelObjectSecurity", "RtlSetDaclSecurityDescriptor",
    }),
    "symbolic_link": frozenset({
        "CreateSymbolicLinkW", "NtCreateSymbolicLinkObject", "CreateHardLinkW",
    }),
    "privilege_adjustment": frozenset({
        "RtlAdjustPrivilege", "AdjustTokenPrivileges",
    }),
    "session_token_retrieval": frozenset({
        "WTSQueryUserToken", "LogonUserW",
        "CreateProcessWithLogonW", "CreateProcessWithTokenW",
    }),
}

ALL_SECURITY_APIS = (
    ACCESS_CHECK_APIS | IMPERSONATION_START_APIS
    | IMPERSONATION_REVERT_APIS | PRIVILEGE_APIS
)

VALIDATION_SIGNAL_APIS: dict[str, frozenset[str]] = {
    "certificate_validation": frozenset({
        "CertVerifyCertificateChainPolicy", "CertGetCertificateChain",
        "CryptVerifySignature", "CryptDecodeObject", "CryptDecodeObjectEx",
    }),
    "security_descriptor_validation": frozenset({
        "RtlValidRelativeSecurityDescriptor",
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    }),
    "token_validation": frozenset({
        "CheckTokenCapability", "RtlCheckTokenCapability",
    }),
    "structured_input_validation": frozenset({
        "SafeArrayAccessData", "CoUnmarshalInterface",
    }),
}

_GETPROCADDRESS_RE = re.compile(
    r"(\w+)\s*=\s*(?:\([^)]*\)\s*)?GetProcAddress\s*\([^,]+,\s*"
    r'["\'](\w+)["\']',
)


# ---------------------------------------------------------------------------
# Indirect call detection (function pointers resolved via GetProcAddress)
# ---------------------------------------------------------------------------

def build_indirect_call_map(db_path: str) -> dict[str, str]:
    """Scan all decompiled functions for ``GetProcAddress`` calls that resolve
    to dangerous APIs.

    Returns ``{global_pointer_variable: resolved_api_name}`` for every
    assignment where the resolved name is in :data:`DANGEROUS_SYSTEM_OPS`.
    This map is built once per module and passed to
    :func:`detect_indirect_dangerous_calls` for per-entry-point checking.
    """
    indirect_map: dict[str, str] = {}
    try:
        from helpers.individual_analysis_db.db import open_individual_analysis_db
        from helpers.individual_analysis_db.records import has_real_decompiled

        with open_individual_analysis_db(db_path) as db:
            rows = db.get_decompiled_functions_slim()
            for row in rows:
                raw_code = row["decompiled_code"]
                code = raw_code if has_real_decompiled(raw_code) else ""
                if "GetProcAddress" not in code:
                    continue
                for match in _GETPROCADDRESS_RE.finditer(code):
                    pointer_var = match.group(1)
                    api_name = match.group(2)
                    if api_name in DANGEROUS_SYSTEM_OPS:
                        indirect_map[pointer_var] = api_name
    except Exception:
        _log.debug("build_indirect_call_map failed for %s", db_path, exc_info=True)
    return indirect_map


def detect_indirect_dangerous_calls(
    decompiled_code: str,
    indirect_call_map: dict[str, str],
) -> list[dict]:
    """Check whether *decompiled_code* calls any pointer from *indirect_call_map*.

    Returns a list of ``{"pointer_name": ..., "resolved_api": ..., "line_number": N}``
    for each detected indirect dangerous call.
    """
    from helpers.individual_analysis_db.records import has_real_decompiled

    if not has_real_decompiled(decompiled_code) or not indirect_call_map:
        return []

    hits: list[dict] = []
    for line_no, line in enumerate(decompiled_code.splitlines(), 1):
        for pointer_var, api_name in indirect_call_map.items():
            if pointer_var in line and "(" in line:
                hits.append({
                    "pointer_name": pointer_var,
                    "resolved_api": api_name,
                    "line_number": line_no,
                })
    return hits


# ---------------------------------------------------------------------------
# Shallow analysis (depth 0 -- direct callees only)
# ---------------------------------------------------------------------------

def extract_callee_names(func_record: dict) -> set[str]:
    """Extract callee function names from ``simple_outbound_xrefs``."""
    outbound = func_record.get("simple_outbound_xrefs", [])
    if isinstance(outbound, str):
        return set()

    names: set[str] = set()
    for xref in outbound:
        if isinstance(xref, dict):
            names.add(xref.get("name", "") or xref.get("function_name", ""))
        elif isinstance(xref, str):
            names.add(xref)
    names.discard("")
    return names


def analyze_method_security_shallow(func_record: dict) -> dict[str, Any]:
    """Analyze a method's access-control pattern from its direct callees."""
    callee_names = extract_callee_names(func_record)

    has_access_check = bool(callee_names & ACCESS_CHECK_APIS)
    has_impersonate = bool(callee_names & IMPERSONATION_START_APIS)
    has_revert = bool(callee_names & IMPERSONATION_REVERT_APIS)
    has_privilege_op = bool(callee_names & PRIVILEGE_APIS)
    dangerous_ops = callee_names & DANGEROUS_SYSTEM_OPS

    impersonation_pattern = "none"
    if has_impersonate and has_revert:
        impersonation_pattern = "correct"
    elif has_impersonate and not has_revert:
        impersonation_pattern = "missing_revert"
    elif not has_impersonate and dangerous_ops:
        impersonation_pattern = "missing_impersonation"

    subcategory_hits: dict[str, list[str]] = {}
    for subcat_name, subcat_apis in DANGEROUS_OP_SUBCATEGORIES.items():
        matched = dangerous_ops & subcat_apis
        if matched:
            subcategory_hits[subcat_name] = sorted(matched)

    return {
        "has_access_check": has_access_check,
        "has_impersonation": has_impersonate,
        "has_revert": has_revert,
        "impersonation_pattern": impersonation_pattern,
        "has_privilege_operation": has_privilege_op,
        "dangerous_system_ops": sorted(dangerous_ops),
        "dangerous_op_subcategories": subcategory_hits,
        "has_ntlm_coercion_risk": bool(subcategory_hits.get("ntlm_coercion")),
        "has_file_io_system_risk": bool(subcategory_hits.get("file_io_system")),
        "access_check_apis": sorted(callee_names & ACCESS_CHECK_APIS),
        "analysis_depth": 0,
    }


# ---------------------------------------------------------------------------
# Deep analysis (depth N -- full callgraph scan)
# ---------------------------------------------------------------------------

def _collect_all_callees_from_children(
    node: dict,
    names: set[str],
    depth_of_first: dict[str, int],
) -> None:
    """Walk the recursive ``children`` tree from ``chain_analysis.py``.

    ``chain_analysis.py --json`` returns a nested tree where each node has
    a ``children`` list of child nodes.  Cycle nodes have
    ``{"cycle": true, "function_name": "..."}`` and no ``children`` key.
    This function collects all function names and their shallowest depth.
    """
    for child in node.get("children", []):
        if child.get("cycle"):
            name = child.get("function_name", "")
            if name:
                names.add(name)
            continue
        name = child.get("function_name", "")
        depth = child.get("depth", 0)
        if name:
            names.add(name)
            if name not in depth_of_first or depth < depth_of_first[name]:
                depth_of_first[name] = depth
        _collect_all_callees_from_children(child, names, depth_of_first)


def _fallback_shallow_from_db(
    db_path: str,
    func_name_or_id: str | int,
) -> dict[str, Any]:
    """Fallback when ``chain_analysis.py`` fails: read the function's own
    row from the analysis DB and run shallow analysis on its real
    ``simple_outbound_xrefs`` instead of discarding them.
    """
    func_record_dict: dict[str, Any] = {"simple_outbound_xrefs": []}
    try:
        from helpers.individual_analysis_db.db import open_individual_analysis_db
        from helpers.individual_analysis_db.records import has_real_decompiled

        with open_individual_analysis_db(db_path) as db:
            if isinstance(func_name_or_id, int):
                rec = db.get_function_by_id(func_name_or_id)
            else:
                matches = db.get_function_by_name(func_name_or_id)
                rec = matches[0] if matches else None
            if rec and rec.simple_outbound_xrefs:
                func_record_dict = {
                    "simple_outbound_xrefs": _json.loads(rec.simple_outbound_xrefs),
                    "decompiled_code": (
                        rec.decompiled_code
                        if has_real_decompiled(rec.decompiled_code)
                        else ""
                    ),
                }
    except Exception:
        _log.debug(
            "DB fallback failed for %s in %s", func_name_or_id, db_path,
            exc_info=True,
        )

    shallow = analyze_method_security_shallow(func_record_dict)
    shallow["analysis_depth"] = 0
    shallow["total_callees_scanned"] = len(extract_callee_names(func_record_dict))
    shallow["deep_analysis_failed"] = True
    shallow["decompiled_code"] = func_record_dict.get("decompiled_code", "")

    callee_names = extract_callee_names(func_record_dict)
    fallback_validation: dict[str, list[str]] = {}
    for cat, apis in VALIDATION_SIGNAL_APIS.items():
        matched_v = callee_names & apis
        if matched_v:
            fallback_validation[cat] = sorted(matched_v)
    if fallback_validation:
        shallow["validation_api_categories"] = fallback_validation

    return shallow


def analyze_method_security_deep(
    db_path: str,
    func_name_or_id: str | int,
    max_depth: int = 4,
    indirect_call_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Analyze a method's security patterns across its full call chain.

    Uses ``chain_analysis.py`` to build the forward call tree to
    *max_depth*, then scans ALL reachable callees for access-check,
    impersonation, and dangerous-operation patterns.

    Parameters
    ----------
    indirect_call_map:
        Optional mapping from ``build_indirect_call_map`` -- pointer
        variable names to resolved dangerous API names.  When provided,
        the entry point's decompiled code is scanned for indirect calls
        through these pointers.

    ``chain_analysis.py --json`` returns a recursive tree with a
    ``children`` key at each node level (not flat ``callees`` or ``nodes``
    arrays).  We walk the tree with
    :func:`_collect_all_callees_from_children` to gather every reachable
    function name and its shallowest depth.
    """
    args = [db_path]
    if isinstance(func_name_or_id, int):
        args.extend(["--id", str(func_name_or_id)])
    else:
        args.extend(["--function", func_name_or_id])
    args.extend(["--depth", str(max_depth), "--json"])

    result = run_skill_script(
        "callgraph-tracer",
        "chain_analysis.py",
        args,
        timeout=60,
        json_output=True,
    )

    if not result.get("success"):
        return _fallback_shallow_from_db(db_path, func_name_or_id)

    json_data = result.get("json_data", {})

    all_callee_names: set[str] = set()
    depth_of_first: dict[str, int] = {}

    _collect_all_callees_from_children(json_data, all_callee_names, depth_of_first)

    if indirect_call_map:
        resolved_additions: set[str] = set()
        for callee_name in all_callee_names:
            if callee_name in indirect_call_map:
                resolved_additions.add(indirect_call_map[callee_name])
        all_callee_names |= resolved_additions

    has_access_check = bool(all_callee_names & ACCESS_CHECK_APIS)
    has_impersonate = bool(all_callee_names & IMPERSONATION_START_APIS)
    has_revert = bool(all_callee_names & IMPERSONATION_REVERT_APIS)
    has_privilege_op = bool(all_callee_names & PRIVILEGE_APIS)
    dangerous_ops = all_callee_names & DANGEROUS_SYSTEM_OPS

    impersonation_pattern = "none"
    if has_impersonate and has_revert:
        impersonation_pattern = "correct"
    elif has_impersonate and not has_revert:
        impersonation_pattern = "missing_revert"
    elif not has_impersonate and dangerous_ops:
        impersonation_pattern = "missing_impersonation"

    access_check_depths = {
        name: depth_of_first[name]
        for name in all_callee_names & ACCESS_CHECK_APIS
        if name in depth_of_first
    }
    impersonation_depths = {
        name: depth_of_first[name]
        for name in all_callee_names & IMPERSONATION_START_APIS
        if name in depth_of_first
    }
    dangerous_op_depths = {
        name: depth_of_first[name]
        for name in dangerous_ops
        if name in depth_of_first
    }

    has_indirect = False
    indirect_hits: list[dict] = []
    if indirect_call_map:
        from helpers.individual_analysis_db.records import has_real_decompiled

        entry_code = json_data.get("decompiled_code", "")
        if has_real_decompiled(entry_code):
            indirect_hits = detect_indirect_dangerous_calls(entry_code, indirect_call_map)
            if indirect_hits:
                has_indirect = True
                for hit in indirect_hits:
                    dangerous_ops.add(hit["resolved_api"])

    subcategory_hits: dict[str, list[str]] = {}
    for subcat_name, subcat_apis in DANGEROUS_OP_SUBCATEGORIES.items():
        matched = dangerous_ops & subcat_apis
        if matched:
            subcategory_hits[subcat_name] = sorted(matched)

    validation_hits: dict[str, list[str]] = {}
    for cat, apis in VALIDATION_SIGNAL_APIS.items():
        matched_v = all_callee_names & apis
        if matched_v:
            validation_hits[cat] = sorted(matched_v)

    result_dict: dict[str, Any] = {
        "has_access_check": has_access_check,
        "has_impersonation": has_impersonate,
        "has_revert": has_revert,
        "impersonation_pattern": impersonation_pattern,
        "has_privilege_operation": has_privilege_op,
        "dangerous_system_ops": sorted(dangerous_ops),
        "dangerous_op_subcategories": subcategory_hits,
        "has_ntlm_coercion_risk": bool(subcategory_hits.get("ntlm_coercion")),
        "has_file_io_system_risk": bool(subcategory_hits.get("file_io_system")),
        "has_local_identity_gate": bool(all_callee_names & LOCAL_IDENTITY_GATE_APIS),
        "local_identity_gate_apis": sorted(all_callee_names & LOCAL_IDENTITY_GATE_APIS),
        "access_check_apis": sorted(all_callee_names & ACCESS_CHECK_APIS),
        "analysis_depth": max_depth,
        "total_callees_scanned": len(all_callee_names),
        "access_check_depths": access_check_depths,
        "impersonation_depths": impersonation_depths,
        "dangerous_op_depths": dangerous_op_depths,
    }
    if has_indirect:
        result_dict["has_indirect_dangerous_ops"] = True
        result_dict["indirect_dangerous_calls"] = indirect_hits
        if not has_impersonate and dangerous_ops:
            result_dict["impersonation_pattern"] = "missing_impersonation"
    if validation_hits:
        result_dict["validation_api_categories"] = validation_hits
    return result_dict


# ---------------------------------------------------------------------------
# Auth-level inference
# ---------------------------------------------------------------------------

def infer_auth_level(security_info: dict) -> str:
    """Infer effective authorization level from security analysis results.

    Works with output from both :func:`analyze_method_security_shallow`
    and :func:`analyze_method_security_deep`.

    Returns one of: ``no_auth_dangerous``, ``no_auth``, ``admin``,
    ``any_authenticated``, ``access_check_only``, ``unknown``.
    """
    if not security_info["has_access_check"] and not security_info["has_impersonation"]:
        if security_info["dangerous_system_ops"]:
            return "no_auth_dangerous"
        return "no_auth"
    if security_info["has_access_check"] and security_info["has_impersonation"]:
        return "admin"
    if security_info["has_impersonation"] and not security_info["has_access_check"]:
        return "any_authenticated"
    if security_info["has_access_check"] and not security_info["has_impersonation"]:
        return "access_check_only"
    return "unknown"
