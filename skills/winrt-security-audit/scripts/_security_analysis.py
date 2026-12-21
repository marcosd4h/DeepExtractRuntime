"""WinRT-specific security pattern analysis.

Extends shared security patterns from ``helpers.security_patterns`` with
WinRT-specific API frozensets (activation, trust level checks, capability
checks, broker forwarding) and WinRT trust boundary inference that combines
code-level analysis with WinRT index server metadata.
"""

from __future__ import annotations

import re
from typing import Any

from helpers.individual_analysis_db.records import has_real_decompiled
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
    "ALL_SECURITY_APIS",
    "ALL_WINRT_SECURITY_APIS",
    "BROKER_FORWARDING_APIS",
    "CAPABILITY_CHECK_APIS",
    "DANGEROUS_SYSTEM_OPS",
    "IMPERSONATION_REVERT_APIS",
    "IMPERSONATION_START_APIS",
    "PRIVILEGE_APIS",
    "TRUST_LEVEL_CHECK_APIS",
    "WINRT_ACTIVATION_APIS",
    "analyze_method_security_deep",
    "analyze_method_security_shallow",
    "decode_activation_filter_policy",
    "detect_winrt_specific_patterns",
    "extract_callee_names",
    "infer_auth_level",
    "infer_trust_boundary_level",
]


# ---------------------------------------------------------------------------
# WinRT-specific API sets
# ---------------------------------------------------------------------------

WINRT_ACTIVATION_APIS = frozenset({
    "RoActivateInstance", "RoGetActivationFactory",
    "Windows.Foundation.ActivateInstance",
})

TRUST_LEVEL_CHECK_APIS = frozenset({
    "RoGetServerActivatableClassRegistration",
    "CoDecideActivationType", "CheckTrustLevel",
})

CAPABILITY_CHECK_APIS = frozenset({
    "CheckTokenCapability", "RtlCheckTokenCapability",
    "CheckTokenMembershipEx",
})

BROKER_FORWARDING_APIS = frozenset({
    "RuntimeBroker_ForwardCall", "SvcHost_BrokerForward",
})

ALL_WINRT_SECURITY_APIS = (
    ALL_SECURITY_APIS | WINRT_ACTIVATION_APIS | TRUST_LEVEL_CHECK_APIS
    | CAPABILITY_CHECK_APIS | BROKER_FORWARDING_APIS
)


# ---------------------------------------------------------------------------
# WinRT trust boundary inference
# ---------------------------------------------------------------------------

def infer_trust_boundary_level(
    security_info: dict,
    server_metadata: dict,
) -> str:
    """Infer WinRT trust boundary level combining code analysis with server metadata.

    Parameters
    ----------
    security_info:
        Output from ``analyze_method_security_deep`` or ``_shallow``.
    server_metadata:
        Dict with keys: ``trust_level``, ``runs_as_system``, ``is_base_trust``,
        ``is_out_of_process``, ``best_risk_tier``, ``access_contexts``.

    Returns one of: ``base_trust_system``, ``in_process``,
    ``base_trust_service``, ``partial_trust_privileged``,
    ``full_trust_privileged``, ``unknown``, or a fallback from
    ``infer_auth_level``.
    """
    if not server_metadata:
        return infer_auth_level(security_info)

    if server_metadata.get("metadata_missing"):
        return "unknown_metadata_missing"

    access_contexts = server_metadata.get("access_contexts", [])
    medium_reachable = any(
        ctx.get("caller_il") == "medium" if isinstance(ctx, dict)
        else "medium_il" in str(ctx)
        for ctx in access_contexts
    )

    runs_as_system = server_metadata.get("runs_as_system", False)
    is_base_trust = server_metadata.get("is_base_trust", False)
    is_oop = server_metadata.get("is_out_of_process", False)
    trust_level = server_metadata.get("trust_level", "")
    best_risk_tier = server_metadata.get("best_risk_tier", "low")

    if runs_as_system and is_base_trust and medium_reachable:
        return "base_trust_system"

    if not is_oop:
        return "in_process"

    if trust_level.lower() == "basetrust" and medium_reachable:
        return "base_trust_service"

    if trust_level.lower() == "partialtrust":
        return "partial_trust_privileged"

    if trust_level.lower() == "fulltrust" and (
        runs_as_system or best_risk_tier in ("critical", "high")
    ):
        return "full_trust_privileged"

    return "unknown"


# ---------------------------------------------------------------------------
# WinRT-specific pattern detection
# ---------------------------------------------------------------------------

def detect_winrt_specific_patterns(callee_names: set[str]) -> dict[str, Any]:
    """Detect WinRT-specific API usage patterns in a set of callee names."""
    return {
        "has_activation": bool(callee_names & WINRT_ACTIVATION_APIS),
        "has_trust_check": bool(callee_names & TRUST_LEVEL_CHECK_APIS),
        "has_capability_check": bool(callee_names & CAPABILITY_CHECK_APIS),
        "has_broker_forwarding": bool(callee_names & BROKER_FORWARDING_APIS),
        "activation_apis": sorted(callee_names & WINRT_ACTIVATION_APIS),
        "trust_check_apis": sorted(callee_names & TRUST_LEVEL_CHECK_APIS),
        "capability_check_apis": sorted(callee_names & CAPABILITY_CHECK_APIS),
        "broker_forwarding_apis": sorted(callee_names & BROKER_FORWARDING_APIS),
    }


# ---------------------------------------------------------------------------
# Activation filter trust-level policy decoding
# ---------------------------------------------------------------------------

_TRUST_LEVEL_NAMES = {"BaseTrust": 0, "PartialTrust": 1, "FullTrust": 2}
_TRUST_CHECK_APIS = frozenset({"CheckTrustLevel", "CoDecideActivationType"})

_TRUST_CMP_RE = re.compile(
    r"trustLevel\s*[=!<>]=?\s*(\d+)"
    r"|(\d+)\s*[=!<>]=?\s*trustLevel",
    re.IGNORECASE,
)

_TRUST_NAME_RE = re.compile(
    r"""(?:["'])(BaseTrust|PartialTrust|FullTrust)(?:["'])""",
    re.IGNORECASE,
)

_RETURN_OK_RE = re.compile(r"\breturn\s+(?:S_OK|0(?:i64|LL)?)\b")
_RETURN_DENY_RE = re.compile(
    r"\breturn\s+(?:E_ACCESSDENIED|0x80070005"
    r"|E_FAIL|0x80004005"
    r"|CO_E_NOT_SUPPORTED|0x80004021)\b",
    re.IGNORECASE,
)


def _analyze_single_filter(code: str) -> dict[str, Any]:
    """Analyze one filter function's decompiled body."""
    trust_apis_found = sorted(
        api for api in _TRUST_CHECK_APIS if api in code
    )
    has_trust_check = bool(trust_apis_found)

    referenced_levels: set[int] = set()
    for m in _TRUST_CMP_RE.finditer(code):
        val = int(m.group(1) or m.group(2))
        if val in (0, 1, 2):
            referenced_levels.add(val)
    for m in _TRUST_NAME_RE.finditer(code):
        name = m.group(1)
        for canon, idx in _TRUST_LEVEL_NAMES.items():
            if name.lower() == canon.lower():
                referenced_levels.add(idx)

    has_accept = bool(_RETURN_OK_RE.search(code))
    has_deny = bool(_RETURN_DENY_RE.search(code))

    accepts: dict[int, bool | None] = {0: None, 1: None, 2: None}

    if has_deny and not has_accept:
        for lvl in (0, 1, 2):
            accepts[lvl] = False
    elif has_accept and not has_deny:
        for lvl in (0, 1, 2):
            accepts[lvl] = True
    elif referenced_levels and has_accept and has_deny:
        for lvl in referenced_levels:
            accepts[lvl] = _infer_level_acceptance(code, lvl)

    return {
        "accepts_base_trust": accepts[0],
        "accepts_partial_trust": accepts[1],
        "accepts_full_trust": accepts[2],
        "has_trust_check": has_trust_check,
        "trust_check_apis": trust_apis_found,
    }


def _infer_level_acceptance(code: str, level: int) -> bool | None:
    """Heuristic: determine if a specific trust level is accepted.

    Scans for ``if (trustLevel == <level>) return S_OK`` vs
    ``return E_ACCESSDENIED`` patterns near the comparison.
    """
    patterns_accept = [
        re.compile(
            rf"trustLevel\s*==\s*{level}\s*\)"
            r"[^;]{{0,120}}\breturn\s+(?:S_OK|0(?:i64|LL)?)\b",
            re.DOTALL | re.IGNORECASE,
        ),
    ]
    patterns_deny = [
        re.compile(
            rf"trustLevel\s*==\s*{level}\s*\)"
            r"[^;]{0,120}\breturn\s+(?:E_ACCESSDENIED|0x80070005)\b",
            re.DOTALL | re.IGNORECASE,
        ),
        re.compile(
            rf"trustLevel\s*!=\s*{level}\s*\)"
            r"[^;]{0,120}\breturn\s+(?:S_OK|0(?:i64|LL)?)\b",
            re.DOTALL | re.IGNORECASE,
        ),
    ]
    for pat in patterns_accept:
        if pat.search(code):
            return True
    for pat in patterns_deny:
        if pat.search(code):
            return False
    return None


def decode_activation_filter_policy(
    filter_functions: list[dict],
) -> dict[str, Any]:
    """Extract trust level acceptance policies from activation filter code.

    Analyzes decompiled activation filter functions to determine which
    trust levels (BaseTrust, PartialTrust, FullTrust) are accepted or
    rejected by each filter.

    Parameters
    ----------
    filter_functions:
        List of dicts with 'function_name', 'function_id', 'decompiled_code'
        as returned by _find_activation_filters() in build_winrt_threat_model.py.
    """
    filters: list[dict[str, Any]] = []

    for entry in filter_functions:
        raw_code = entry.get("decompiled_code", "")
        code = raw_code if has_real_decompiled(raw_code) else ""
        info = _analyze_single_filter(code)
        info["function_name"] = entry.get("function_name", "")
        filters.append(info)

    restrictive_count = 0
    permissive_count = 0
    for f in filters:
        if f["accepts_base_trust"] is False or f["accepts_partial_trust"] is False:
            restrictive_count += 1
        elif (
            f["accepts_base_trust"] is True
            and f["accepts_partial_trust"] is True
            and f["accepts_full_trust"] is True
        ):
            permissive_count += 1

    if not filters:
        overall = "unknown"
    elif restrictive_count > permissive_count:
        overall = "restrictive"
    elif permissive_count > 0 and restrictive_count == 0:
        overall = "permissive"
    else:
        overall = "unknown"

    return {"filters": filters, "overall_policy": overall}
