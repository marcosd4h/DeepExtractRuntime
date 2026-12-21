"""Decode RPC security callback opnum-range access policies.

Heuristically extracts per-opnum reachability from decompiled security
callback code.  Pattern-matches on RPC_CALL_ATTRIBUTES_V2_W field
checks and opnum-range comparisons.
"""

from __future__ import annotations

import re
from typing import Any

from helpers.individual_analysis_db.records import has_real_decompiled


# ---------------------------------------------------------------------------
# Compiled patterns for Hex-Rays decompiler output
# ---------------------------------------------------------------------------

# (unsigned __int16)(var - N) <= M  →  opnum range [N, N+M]
_OPNUM_RANGE_RE = re.compile(
    r"\(unsigned\s+__int16\)"
    r"\((\w+)\s*-\s*(0x[0-9A-Fa-f]+|\d+)\)"
    r"\s*<=\s*(0x[0-9A-Fa-f]+|\d+)u?",
)

# Fallback without the unsigned __int16 cast
_OPNUM_RANGE_NOCAST_RE = re.compile(
    r"(?<!\w)"
    r"\((\w+)\s*-\s*(0x[0-9A-Fa-f]+|\d+)\)"
    r"\s*<=\s*(0x[0-9A-Fa-f]+|\d+)u?",
)

# Assembly fallback: sub reg, 0xNN ... cmp reg, M ... jbe
_ASM_SUB_CMP_RE = re.compile(
    r"sub\s+(\w+),\s*(0x[0-9A-Fa-f]+|\d+)"
    r".*?"
    r"cmp\s+\1,\s*(0x[0-9A-Fa-f]+|\d+)",
    re.DOTALL,
)

# Transport protocol string literal (ncacn_np, ncalrpc, etc.)
_TRANSPORT_RE = re.compile(
    r'L?"(ncacn_np|ncalrpc|ncacn_ip_tcp|ncacn_http)"',
)

# IsClientLocal gating -- Hex-Rays DWORD1() notation or named field
_LOCAL_CHECK_RE = re.compile(
    r"DWORD1\(\w+\)\s*!=\s*1"
    r"|DWORD1\(\w+\)\s*==\s*0"
    r"|!DWORD1\(\w+\)"
    r"|IsClientLocal\s*[!=<>]",
)

# Cluster account bypass call
_CLUSTER_RE = re.compile(r"SsIsCallerClusterAccount\s*\(")

# Equality-exclusion bypass: if ( v17 != 2 && v17 != 5 ) -- skips impersonation for those opnums
_OPNUM_NEQNEQ_RE = re.compile(
    r"if\s*\(\s*(\w+)\s*!=\s*(\d+)\s*&&\s*\1\s*!=\s*(\d+)\s*\)"
)

# OR-equality bypass: if ( v17 == 2 || v17 == 5 ) -- skips to bypass label for those opnums
_OPNUM_EQEQ_OR_RE = re.compile(
    r"if\s*\(\s*(\w+)\s*==\s*(\d+)\s*\|\|\s*\1\s*==\s*(\d+)\s*\)"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_int_literal(text: str) -> int:
    """Parse a C integer literal (decimal or 0x hex, optional u/L suffix)."""
    text = text.rstrip("uUlL")
    return int(text, 16) if text.startswith(("0x", "0X")) else int(text)


def _classify_range(start: int, bound: int, context: str) -> dict:
    """Build a range dict with reachability inferred from *context*.

    *context* should be the source line (or narrow window) containing the
    range check so that gating conditions from adjacent ``||`` clauses
    on neighbouring lines do not bleed in.
    """
    has_local = bool(_LOCAL_CHECK_RE.search(context))
    has_cluster = bool(_CLUSTER_RE.search(context))

    if has_local and has_cluster:
        reachability = "cluster_or_local"
        condition: str | None = (
            "IsClientLocal == 1 OR SsIsCallerClusterAccount()"
        )
    elif has_local:
        reachability = "local_only"
        condition = "IsClientLocal == 1"
    else:
        reachability = "unknown"
        condition = None

    return {
        "range_start": start,
        "range_end": start + bound,
        "reachability": reachability,
        "condition": condition,
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def decode_security_callback_policies(
    security_callbacks: list[dict],
) -> dict[str, Any]:
    """Decode opnum-range access policies from security callback code.

    Parameters
    ----------
    security_callbacks:
        List of dicts with ``function_name``, ``function_id``,
        ``decompiled_code``, ``function_signature`` as returned by
        ``_find_security_callbacks()`` in ``build_rpc_threat_model.py``.

    Returns
    -------
    dict
        ``policies`` -- per-callback decoded policy list.
        ``opnum_reachability`` -- flat ``{opnum: reachability}`` lookup
        built from all detected ranges (int keys).
    """
    policies: list[dict] = []
    opnum_reachability: dict[int, str] = {}

    for cb in security_callbacks:
        code = cb.get("decompiled_code", "")
        name = cb.get("function_name", "unknown")
        if not has_real_decompiled(code):
            continue

        policy = _decode_single_callback(
            code, name, outbound_xrefs=cb.get("outbound_xrefs"),
        )
        policies.append(policy)

        for rng in policy["opnum_ranges"]:
            for opnum in range(rng["range_start"], rng["range_end"] + 1):
                opnum_reachability[opnum] = rng["reachability"]

    return {
        "policies": policies,
        "opnum_reachability": opnum_reachability,
    }


def compute_opnum_reachability(
    opnum: int | None,
    callback_policies: dict,
) -> str:
    """Return reachability for a single opnum.

    Looks up *opnum* in the pre-computed ``opnum_reachability`` table
    produced by :func:`decode_security_callback_policies`.

    Returns one of ``"remote"``, ``"local_only"``,
    ``"cluster_or_local"``, or ``"unknown"``.
    """
    if opnum is None:
        return "unknown"
    lookup = callback_policies.get("opnum_reachability", {})
    # int keys natively; fall back to str keys after JSON round-trip.
    # Default to "unknown" (not "remote") when opnum not in map -- the AI
    # scanner must read the callback code to determine reachability.
    return lookup.get(opnum, lookup.get(str(opnum), "unknown"))


# ---------------------------------------------------------------------------
# Well-known SID map (Revision=1 authority=5 SIDs)
# ---------------------------------------------------------------------------

_SID_WELLKNOWN: dict[str, str] = {
    "S-1-5-18": "NT AUTHORITY\\SYSTEM (LocalSystem)",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
    "S-1-5-6": "NT AUTHORITY\\SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-547": "BUILTIN\\Power Users",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-11": "NT AUTHORITY\\Authenticated Users",
    "S-1-5-2": "NT AUTHORITY\\NETWORK",
    "S-1-1-0": "Everyone",
}

_RESTRICTIVE_SIDS: frozenset[str] = frozenset({
    "S-1-5-18",   # LocalSystem
    "S-1-5-19",   # LocalService
    "S-1-5-20",   # NetworkService
    "S-1-5-6",    # Service
})

_ADMIN_SIDS: frozenset[str] = frozenset({
    "S-1-5-32-544",  # Administrators
    "S-1-5-32-549",  # Server Operators
})

# SID local array initialisation: SidToCheck[N] = <int>;
_SID_ARRAY_INIT_RE = re.compile(
    r"(\w+)\[(\d+)\]\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*;",
)

# RpcServerInqCallAttributesW presence (for Fix 6A)
_CALL_ATTRIBUTES_RE = re.compile(
    r"RpcServerInqCallAttributes[AW]?\s*\(",
)


def _decode_sid_from_code(code: str) -> str | None:
    """Extract a SID from local-array integer initialisation in decompiled code.

    Looks for patterns like:
        SidToCheck[0] = 257;    // 0x00000101: Rev=1, SubAuthCount=1
        SidToCheck[1] = 83886080; // 0x05000000: Authority = {0,0,0,0,0,5} = NT
        SidToCheck[2] = 18;     // SubAuthority[0] = 18

    Returns a SID string like ``"S-1-5-18"`` or ``None`` if parsing fails.
    """
    arrays: dict[str, dict[int, int]] = {}
    for m in _SID_ARRAY_INIT_RE.finditer(code):
        var_name = m.group(1)
        index = int(m.group(2))
        value = _parse_int_literal(m.group(3))
        arrays.setdefault(var_name, {})[index] = value

    for var_name, vals in arrays.items():
        if 0 not in vals or 1 not in vals:
            continue
        sid = _try_decode_sid_ints(vals)
        if sid:
            return sid
    return None


def _try_decode_sid_ints(vals: dict[int, int]) -> str | None:
    """Decode a SID from DWORD array values."""
    dw0 = vals.get(0, 0)
    revision = dw0 & 0xFF
    sub_auth_count = (dw0 >> 8) & 0xFF
    if revision != 1 or sub_auth_count == 0 or sub_auth_count > 15:
        return None

    dw1 = vals.get(1, 0)
    authority = int.from_bytes(b"\x00\x00" + dw1.to_bytes(4, "little"), "big")

    sub_auths: list[int] = []
    for i in range(sub_auth_count):
        sa = vals.get(2 + i)
        if sa is None:
            break
        sub_auths.append(sa)

    if not sub_auths:
        return None

    parts = [f"S-{revision}-{authority}"] + [str(sa) for sa in sub_auths]
    return "-".join(parts)


def _decode_caller_identity(
    code: str,
    outbound_xrefs: list[dict] | None = None,
) -> dict[str, Any] | None:
    """Decode caller identity enforcement from callback code.

    Uses xref ground truth AND decompiled code text to detect
    CheckTokenMembership / PrivilegeCheck / CheckTokenCapability, then
    parses the SID from code as best-effort enrichment.
    """
    xref_names: set[str] = set()
    if outbound_xrefs:
        for xref in outbound_xrefs:
            name = xref.get("callee_name", xref.get("name", ""))
            if name:
                xref_names.add(name)

    _IDENTITY_APIS = (
        "CheckTokenMembership", "PrivilegeCheck",
        "CheckTokenCapability", "RtlCheckTokenCapability",
    )
    for api in _IDENTITY_APIS:
        if api not in xref_names and api in code:
            xref_names.add(api)

    if "CheckTokenMembership" in xref_names:
        sid = _decode_sid_from_code(code)
        result: dict[str, Any] = {
            "api": "CheckTokenMembership",
            "enforcement_type": "membership_check",
        }
        if sid:
            result["sid"] = sid
            result["sid_description"] = _SID_WELLKNOWN.get(sid, sid)
        return result

    if "PrivilegeCheck" in xref_names:
        return {"api": "PrivilegeCheck", "enforcement_type": "privilege_check"}

    if "CheckTokenCapability" in xref_names or "RtlCheckTokenCapability" in xref_names:
        api = "CheckTokenCapability" if "CheckTokenCapability" in xref_names else "RtlCheckTokenCapability"
        return {"api": api, "enforcement_type": "capability_check"}

    return None


def _compute_default_reachability(
    transport: str | None,
    caller_identity: dict | None,
) -> str:
    """Derive default_reachability from transport and identity enforcement."""
    if caller_identity:
        sid = caller_identity.get("sid", "")
        if sid in _RESTRICTIVE_SIDS:
            return "system_only"
        if sid in _ADMIN_SIDS:
            return "admin_only"
        enforcement = caller_identity.get("enforcement_type", "")
        if enforcement in ("membership_check", "privilege_check", "capability_check"):
            return "restricted_identity_check"
    return "remote"


# ---------------------------------------------------------------------------
# Internal: single-callback decoder
# ---------------------------------------------------------------------------


def _decode_single_callback(
    code: str,
    name: str,
    outbound_xrefs: list[dict] | None = None,
) -> dict:
    """Decode one security callback's access policy."""
    transport = _detect_transport(code)
    caller_identity = _decode_caller_identity(code, outbound_xrefs)
    uses_call_attrs = bool(_CALL_ATTRIBUTES_RE.search(code))

    policy: dict[str, Any] = {
        "callback_name": name,
        "transport_restriction": transport,
        "opnum_ranges": _detect_opnum_ranges(code),
        "default_reachability": _compute_default_reachability(
            transport, caller_identity
        ),
    }
    if caller_identity:
        policy["caller_identity"] = caller_identity
    if uses_call_attrs:
        policy["uses_call_attributes"] = True
        policy["call_attributes_note"] = (
            "Callback queries RPC_CALL_ATTRIBUTES -- may have field-value "
            "bypass paths that skip identity enforcement. Scanner must read "
            "callback code and identify bypass conditions."
        )
    # Flag if any conditional bypass was detected in opnum_ranges
    if any(r.get("reachability") == "conditional_bypass" for r in policy["opnum_ranges"]):
        policy["impersonation_conditional"] = True
        if "call_attributes_note" not in policy:
            policy["call_attributes_note"] = (
                "Callback has opnum-conditional impersonation skip -- "
                "CheckTokenMembership called with NULL TokenHandle for bypass opnums"
            )
    return policy


def _detect_transport(code: str) -> str | None:
    """Detect required transport from protocol-string comparisons."""
    m = _TRANSPORT_RE.search(code)
    return m.group(1) if m else None


def _detect_opnum_ranges(code: str) -> list[dict]:
    """Extract opnum ranges and per-range reachability conditions.

    Uses line-scoped context to associate each range with its gating
    condition (IsClientLocal, cluster account check, etc.).  This avoids
    bleed-over from adjacent ``||`` clauses on neighbouring lines.
    """
    ranges: list[dict] = []
    seen: set[tuple[int, int]] = set()

    for line in code.splitlines():
        for pat in (_OPNUM_RANGE_RE, _OPNUM_RANGE_NOCAST_RE):
            for m in pat.finditer(line):
                start = _parse_int_literal(m.group(2))
                bound = _parse_int_literal(m.group(3))
                key = (start, start + bound)
                if key in seen:
                    continue
                seen.add(key)
                ranges.append(_classify_range(start, bound, line))

    # Assembly fallback -- sub/cmp pairs may span multiple lines
    for m in _ASM_SUB_CMP_RE.finditer(code):
        start = _parse_int_literal(m.group(2))
        bound = _parse_int_literal(m.group(3))
        key = (start, start + bound)
        if key in seen:
            continue
        seen.add(key)
        ctx_lo = max(0, m.start() - 120)
        ctx_hi = min(len(code), m.end() + 120)
        ranges.append(_classify_range(start, bound, code[ctx_lo:ctx_hi]))

    # Equality-exclusion bypass: if (v17 != A && v17 != B) skips impersonation block.
    # Only applied when RpcServerInqCallAttributesW is present (caller queries call attributes).
    if bool(_CALL_ATTRIBUTES_RE.search(code)):
        for line in code.splitlines():
            for pat in (_OPNUM_NEQNEQ_RE, _OPNUM_EQEQ_OR_RE):
                m = pat.search(line)
                if m:
                    val_a = int(m.group(2))
                    val_b = int(m.group(3))
                    key = (val_a, val_b)
                    if key in seen:
                        continue
                    seen.add(key)
                    ranges.append({
                        "range_start": val_a,
                        "range_end": val_a,
                        "reachability": "conditional_bypass",
                        "condition": (
                            f"opnum {val_a} or {val_b} skips impersonation — "
                            f"CheckTokenMembership called with NULL TokenHandle"
                        ),
                        "bypass_values": [val_a, val_b],
                    })

    ranges.sort(key=lambda r: r["range_start"])
    return ranges
