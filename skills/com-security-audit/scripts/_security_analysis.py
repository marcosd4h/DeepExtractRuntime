"""COM-specific security pattern analysis.

Extends shared security patterns from ``helpers.security_patterns`` with
COM-specific API frozensets (activation, marshalling, elevation, launch
permissions) and COM security posture inference that combines code-level
analysis with COM index metadata.
"""

from __future__ import annotations

import re
from typing import Any

from helpers.security_patterns import (  # noqa: F401 -- re-exports
    ACCESS_CHECK_APIS,
    ALL_SECURITY_APIS,
    DANGEROUS_SYSTEM_OPS,
    DANGEROUS_OP_SUBCATEGORIES,
    IMPERSONATION_REVERT_APIS,
    IMPERSONATION_START_APIS,
    PRIVILEGE_APIS,
    analyze_method_security_deep,
    analyze_method_security_shallow,
    build_indirect_call_map,
    extract_callee_names,
    infer_auth_level,
)

__all__ = [
    "ACCESS_CHECK_APIS",
    "ALL_COM_SECURITY_APIS",
    "ALL_SECURITY_APIS",
    "COM_ACTIVATION_APIS",
    "DANGEROUS_SYSTEM_OPS",
    "ELEVATION_APIS",
    "IMPERSONATION_REVERT_APIS",
    "IMPERSONATION_START_APIS",
    "LAUNCH_PERMISSION_APIS",
    "MARSHALLING_APIS",
    "PRIVILEGE_APIS",
    "analyze_method_security_deep",
    "analyze_method_security_shallow",
    "decode_com_init_security",
    "detect_com_specific_patterns",
    "extract_callee_names",
    "infer_auth_level",
    "infer_com_security_posture",
]


# ---------------------------------------------------------------------------
# COM-specific API sets
# ---------------------------------------------------------------------------

COM_ACTIVATION_APIS = frozenset({
    "CoCreateInstance", "CoCreateInstanceEx",
    "CoGetClassObject", "CoGetClassObjectFromURL",
})

LAUNCH_PERMISSION_APIS = frozenset({
    "CoInitializeSecurity", "CoQueryProxyBlanket",
    "CoSetProxyBlanket", "CoQueryClientBlanket",
})

MARSHALLING_APIS = frozenset({
    "CoMarshalInterface", "CoUnmarshalInterface",
    "CoMarshalInterThreadInterfaceInStream",
    "CoGetInterfaceAndReleaseStream",
})

ELEVATION_APIS = frozenset({
    "CoCreateInstanceAsAdmin", "ShellExecuteExW",
})

ALL_COM_SECURITY_APIS = (
    ALL_SECURITY_APIS | COM_ACTIVATION_APIS | LAUNCH_PERMISSION_APIS
    | MARSHALLING_APIS | ELEVATION_APIS
)


# ---------------------------------------------------------------------------
# COM security posture inference
# ---------------------------------------------------------------------------

def infer_com_security_posture(
    security_info: dict,
    server_metadata: dict,
) -> str:
    """Infer COM security posture combining code analysis with server metadata.

    Parameters
    ----------
    security_info:
        Output from ``analyze_method_security_deep`` or ``_shallow``.
    server_metadata:
        Dict with keys: ``risk_tier``, ``runs_as_system``, ``can_elevate``,
        ``is_out_of_process``, ``has_permissive_launch``.

    Returns one of: ``critical_unprotected``, ``critical_protected``,
    ``high_elevatable``, ``high_permissive``, ``medium``, ``low``, ``unknown``.
    """
    risk_tier = server_metadata.get("risk_tier", "low")
    if server_metadata.get("metadata_missing"):
        return "unknown"
    runs_as_system = server_metadata.get("runs_as_system", False)
    can_elevate = server_metadata.get("can_elevate", False)
    is_oop = server_metadata.get("is_out_of_process", False)
    has_permissive = server_metadata.get("has_permissive_launch", False)

    has_impersonation = security_info.get("has_impersonation", False)
    has_access_check = security_info.get("has_access_check", False)

    if risk_tier == "critical" or (runs_as_system and is_oop):
        if not has_impersonation and not has_access_check:
            return "critical_unprotected"
        return "critical_protected"

    if can_elevate:
        return "high_elevatable"

    if has_permissive and is_oop:
        return "high_permissive"

    if risk_tier in ("high", "medium"):
        return "medium"

    if risk_tier == "low":
        return "low"

    return "unknown"


# ---------------------------------------------------------------------------
# COM-specific pattern detection
# ---------------------------------------------------------------------------

def detect_com_specific_patterns(callee_names: set[str]) -> dict[str, Any]:
    """Detect COM-specific API usage patterns in a set of callee names."""
    return {
        "has_marshalling": bool(callee_names & MARSHALLING_APIS),
        "has_com_activation": bool(callee_names & COM_ACTIVATION_APIS),
        "has_elevation_api": bool(callee_names & ELEVATION_APIS),
        "has_launch_permission_setup": bool(callee_names & LAUNCH_PERMISSION_APIS),
        "marshalling_apis": sorted(callee_names & MARSHALLING_APIS),
        "activation_apis": sorted(callee_names & COM_ACTIVATION_APIS),
        "elevation_apis": sorted(callee_names & ELEVATION_APIS),
        "launch_permission_apis": sorted(callee_names & LAUNCH_PERMISSION_APIS),
    }


# ---------------------------------------------------------------------------
# CoInitializeSecurity parameter decoding
# ---------------------------------------------------------------------------

_AUTHN_LEVELS: dict[int, str] = {
    0: "RPC_C_AUTHN_LEVEL_DEFAULT",
    1: "RPC_C_AUTHN_LEVEL_NONE",
    2: "RPC_C_AUTHN_LEVEL_CONNECT",
    3: "RPC_C_AUTHN_LEVEL_CALL",
    4: "RPC_C_AUTHN_LEVEL_PKT",
    5: "RPC_C_AUTHN_LEVEL_PKT_INTEGRITY",
    6: "RPC_C_AUTHN_LEVEL_PKT_PRIVACY",
}

_IMP_LEVELS: dict[int, str] = {
    0: "RPC_C_IMP_LEVEL_DEFAULT",
    1: "RPC_C_IMP_LEVEL_ANONYMOUS",
    2: "RPC_C_IMP_LEVEL_IDENTIFY",
    3: "RPC_C_IMP_LEVEL_IMPERSONATE",
    4: "RPC_C_IMP_LEVEL_DELEGATE",
}

_EOAC_FLAGS: dict[int, str] = {
    0x0001: "EOAC_MUTUAL_AUTH",
    0x0004: "EOAC_STATIC_CLOAKING",
    0x0008: "EOAC_DYNAMIC_CLOAKING",
    0x0010: "EOAC_ANY_AUTHORITY",
    0x0020: "EOAC_NO_CUSTOM_MARSHAL",
    0x0040: "EOAC_DISABLE_AAA",
    0x0100: "EOAC_SECURE_REFS",
    0x0200: "EOAC_ACCESS_CONTROL",
    0x0400: "EOAC_APPID",
    0x2000: "EOAC_REQUIRE_FULLSIC",
    0x4000: "EOAC_AUTO_IMPERSONATE",
    0x8000: "EOAC_DEFAULT",
}

_CALL_RE = re.compile(
    r"CoInitializeSecurity\s*\(", re.IGNORECASE,
)


def _resolve_eoac(value: int) -> str:
    if value == 0:
        return "EOAC_NONE"
    parts: list[str] = []
    for flag, name in sorted(_EOAC_FLAGS.items()):
        if value & flag:
            parts.append(name)
    return " | ".join(parts) if parts else str(value)


def _try_int(token: str) -> int | None:
    """Parse an integer from a decompiled token (decimal, hex, or cast)."""
    token = token.strip()
    token = re.sub(r"\([^)]*\)\s*", "", token)
    token = token.rstrip("uUlL")
    try:
        return int(token, 0)
    except (ValueError, TypeError):
        return None


def decode_com_init_security(init_code: str) -> dict[str, Any]:
    """Extract CoInitializeSecurity parameters from server initialization code.

    Pattern-matches on CoInitializeSecurity(pSecDesc, cAuthSvc, asAuthSvc,
    pReserved1, dwAuthnLevel, dwImpLevel, pAuthList, dwCapabilities,
    pReserved3) calls in decompiled code to extract the default
    authentication and impersonation levels for the COM server.

    Returns dict with detected parameters or empty dict if not found.
    """
    m = _CALL_RE.search(init_code)
    if not m:
        return {"found": False}

    start = m.start()
    depth = 0
    end = -1
    for i in range(m.end() - 1, len(init_code)):
        ch = init_code[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    if end == -1:
        return {"found": False}

    raw_call = init_code[start:end]
    inner = init_code[m.end():end - 1]

    args: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in inner:
        if ch in "([{":
            depth += 1
            current.append(ch)
        elif ch in ")]}":
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        args.append("".join(current).strip())

    result: dict[str, Any] = {"found": True, "raw_call": raw_call}

    if len(args) >= 1:
        sec_desc = args[0].strip()
        result["has_security_descriptor"] = sec_desc not in ("0", "NULL", "0i64", "0LL")
    else:
        result["has_security_descriptor"] = False

    if len(args) >= 5:
        authn_val = _try_int(args[4])
        if authn_val is not None:
            result["authn_level"] = _AUTHN_LEVELS.get(authn_val, authn_val)
        else:
            result["authn_level"] = args[4].strip()

    if len(args) >= 6:
        imp_val = _try_int(args[5])
        if imp_val is not None:
            result["imp_level"] = _IMP_LEVELS.get(imp_val, imp_val)
        else:
            result["imp_level"] = args[5].strip()

    if len(args) >= 8:
        cap_val = _try_int(args[7])
        if cap_val is not None:
            result["capabilities"] = _resolve_eoac(cap_val)
        else:
            result["capabilities"] = args[7].strip()

    return result
