"""Discover internal dispatch tables (function-pointer arrays) from IDA
extraction data.

Finds tables by scanning ``inbound_xrefs`` for Data/Offset references from
``.data`` and ``.rdata`` segments that point to functions at contiguous
addresses.  Returns raw structural data for AI scanner consumption -- all
semantic interpretation (table purpose, attacker model, parallel-family
pairing) is performed by the AI triage agent, not this module.

Usage::

    from helpers.dispatch_table_discovery import discover_dispatch_tables

    result = discover_dispatch_tables("extracted_dbs/dns_exe_ae0ddec06d.db")
    # result["dispatch_tables"] -> list of DispatchTable dicts
"""

from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Optional

from .errors import ScriptError, ErrorCode
from .individual_analysis_db import (
    import_source_dll,
    open_individual_analysis_db,
)
from .individual_analysis_db.records import (
    has_real_decompiled,
    is_json_sentinel_dict,
)

_log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structures (structural facts only -- no semantic fields)
# ---------------------------------------------------------------------------

@dataclass
class DispatchSlot:
    """A single slot in a dispatch table."""
    index: int
    function_name: str
    function_id: Optional[int]
    signature: str
    source_ea: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DispatchSite:
    """A function that references a dispatch table (candidate dispatcher)."""
    function_name: str
    function_id: int
    decompiled_code: Optional[str] = None
    assembly_code: Optional[str] = None
    outbound_xrefs: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        if d.get("decompiled_code") and len(d["decompiled_code"]) > 50000:
            d["decompiled_code"] = d["decompiled_code"][:50000] + "\n// ... truncated ..."
        if d.get("assembly_code") and len(d["assembly_code"]) > 50000:
            d["assembly_code"] = d["assembly_code"][:50000] + "\n; ... truncated ..."
        return d


@dataclass(frozen=True)
class DispatchIndexPolicy:
    """How a dispatcher indexes into a function-pointer table.

    The policy is inferred from dispatcher/helper code when possible.  It is
    intentionally structural: it records bounded/remapped/default-slot behavior
    without assigning protocol-specific meaning to the index values.
    """
    source_function: str
    max_reachable_slot: int
    default_slot: Optional[int] = None
    confidence: str = "heuristic"
    evidence: list[str] = field(default_factory=list)
    remapped_ranges: list[dict[str, int]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DispatchTable:
    """A discovered function-pointer dispatch table."""
    table_id: str
    name: Optional[str]
    address: str
    slot_width: int
    slot_count: int
    segment: str
    structural_signals: dict
    dispatch_sites: list[DispatchSite] = field(default_factory=list)
    slots: list[DispatchSlot] = field(default_factory=list)
    co_indexed_tables: list[str] = field(default_factory=list)
    null_slots: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = {
            "table_id": self.table_id,
            "name": self.name,
            "address": self.address,
            "slot_width": self.slot_width,
            "slot_count": self.slot_count,
            "segment": self.segment,
            "structural_signals": self.structural_signals,
            "dispatch_sites": [s.to_dict() for s in self.dispatch_sites],
            "slots": [s.to_dict() for s in self.slots],
            "co_indexed_tables": self.co_indexed_tables,
            "null_slots": self.null_slots,
        }
        return d


# ---------------------------------------------------------------------------
# Internal: xref scanning
# ---------------------------------------------------------------------------

_EXCLUDED_SEGMENTS = frozenset({".pdata", ".idata"})

_PARSE_JSON = None  # lazy import


def _parse_json_safe(raw: Any) -> Any:
    """Parse JSON string or return as-is if already parsed."""
    global _PARSE_JSON
    if _PARSE_JSON is None:
        from . import parse_json_safe as _pjs
        _PARSE_JSON = _pjs
    return _PARSE_JSON(raw)


def _detect_slot_width(db_path: str) -> int:
    """Detect pointer size from PE machine type in file_info / imports."""
    try:
        with open_individual_analysis_db(db_path) as db:
            fi = db.get_file_info()
            if fi is None:
                return 8
            sections = _parse_json_safe(fi.sections)
            if isinstance(sections, list) and sections:
                for sec in sections:
                    if not isinstance(sec, dict) or is_json_sentinel_dict(sec):
                        continue
                    chars = sec.get("characteristics", "")
                    if "IMAGE_FILE_MACHINE_I386" in str(chars):
                        return 4
            if hasattr(db, "get_imports"):
                for row in db.get_imports():
                    if not isinstance(row, dict) or is_json_sentinel_dict(row):
                        continue
                    dll = import_source_dll(row).lower()
                    if "wow64" in dll:
                        return 4
            imports = _parse_json_safe(fi.imports)
            if isinstance(imports, list):
                for imp in imports:
                    if not isinstance(imp, dict) or is_json_sentinel_dict(imp):
                        continue
                    dll = (
                        imp.get("module_name")
                        or imp.get("raw_module_name")
                        or imp.get("dll")
                        or imp.get("name")
                        or ""
                    ).lower()
                    if "wow64" in dll:
                        return 4
    except Exception:
        pass
    return 8


_detect_ptr_size = _detect_slot_width


def _extract_data_xrefs(db_path: str) -> dict[str, list[dict]]:
    """Scan all functions' inbound_xrefs for data-segment Offset references.

    Returns mapping: source_ea (hex) -> list of {function_name, function_id,
    source_function_name, segment, is_vtable_candidate}.
    """
    data_refs: dict[str, list[dict]] = defaultdict(list)

    with open_individual_analysis_db(db_path) as db:
        for func in db.iter_functions(batch_size=500):
            raw_xrefs = _parse_json_safe(func.inbound_xrefs)
            if not raw_xrefs or not isinstance(raw_xrefs, list):
                continue

            for xref in raw_xrefs:
                if xref.get("is_code", True):
                    continue
                if xref.get("xref_type") != "Offset":
                    continue
                if (xref.get("source_module_name") or "").lower() not in ("data", ""):
                    if xref.get("source_module_host", "").lower() != "data":
                        continue

                loc = xref.get("source_location_details", "")
                segment = ""
                if ".pdata" in loc:
                    continue
                if ".idata" in loc:
                    continue
                if ".rdata" in loc:
                    segment = ".rdata"
                elif ".data" in loc:
                    segment = ".data"
                else:
                    segment = ".data"

                source_ea = xref.get("source_ea", "")
                if not source_ea:
                    continue

                data_refs[source_ea].append({
                    "function_name": func.function_name,
                    "function_id": func.function_id,
                    "source_function_name": xref.get("source_function_name", ""),
                    "segment": segment,
                    "is_vtable_candidate": xref.get("is_vtable_candidate", False),
                    "function_signature": func.function_signature or "",
                })

    return dict(data_refs)


def _group_into_tables(
    data_refs: dict[str, list[dict]],
    slot_width: int,
    max_gap_slots: int = 2,
    min_slots: int = 3,
) -> list[dict]:
    """Group contiguous data-xref addresses into candidate tables.

    Returns list of raw table dicts with address ranges and slot mappings.
    """
    if not data_refs:
        return []

    sorted_addrs = sorted(data_refs.keys(), key=lambda x: int(x, 16))
    if not sorted_addrs:
        return []

    tables: list[dict] = []
    current_group: list[str] = [sorted_addrs[0]]
    current_symbols = _table_symbols_for_addr(data_refs, sorted_addrs[0])

    for i in range(1, len(sorted_addrs)):
        prev_addr = int(sorted_addrs[i - 1], 16)
        curr_addr = int(sorted_addrs[i], 16)
        gap_slots = (curr_addr - prev_addr) // slot_width
        curr_symbols = _table_symbols_for_addr(data_refs, sorted_addrs[i])
        starts_new_named_table = bool(
            curr_symbols
            and current_group
            and not (curr_symbols & current_symbols)
        )

        if (
            not starts_new_named_table
            and gap_slots <= max_gap_slots
            and (curr_addr - prev_addr) % slot_width == 0
        ):
            current_group.append(sorted_addrs[i])
            current_symbols |= curr_symbols
        else:
            if len(current_group) >= min_slots:
                tables.append(_build_table_from_group(
                    current_group, data_refs, slot_width
                ))
            current_group = [sorted_addrs[i]]
            current_symbols = curr_symbols

    if len(current_group) >= min_slots:
        tables.append(_build_table_from_group(
            current_group, data_refs, slot_width
        ))

    return tables


def _table_symbols_for_addr(
    data_refs: dict[str, list[dict]],
    addr_hex: str,
) -> set[str]:
    """Return real data-symbol names attached to one pointer slot."""
    symbols: set[str] = set()
    for entry in data_refs.get(addr_hex, []):
        name = entry.get("source_function_name") or ""
        if name and not name.startswith("."):
            symbols.add(name)
    return symbols

def _build_table_from_group(
    addrs: list[str],
    data_refs: dict[str, list[dict]],
    slot_width: int,
) -> dict:
    """Build a raw table dict from a group of contiguous addresses."""
    base_addr = int(addrs[0], 16)
    max_addr = int(addrs[-1], 16)

    table_name = None
    segment = ".data"
    has_vtable_candidate = False

    slots: list[dict] = []
    populated_indices: set[int] = set()

    for addr_hex in addrs:
        addr_int = int(addr_hex, 16)
        slot_index = (addr_int - base_addr) // slot_width

        for entry in data_refs[addr_hex]:
            if not table_name and entry.get("source_function_name"):
                sfn = entry["source_function_name"]
                if not sfn.startswith(".") and sfn != "":
                    table_name = sfn
            if entry.get("segment"):
                segment = entry["segment"]
            if entry.get("is_vtable_candidate"):
                has_vtable_candidate = True

            slots.append({
                "index": slot_index,
                "function_name": entry["function_name"],
                "function_id": entry["function_id"],
                "signature": entry.get("function_signature", ""),
                "source_ea": addr_hex,
            })
            populated_indices.add(slot_index)

    total_slot_count = (max_addr - base_addr) // slot_width + 1
    null_slot_indices = sorted(
        set(range(total_slot_count)) - populated_indices
    )

    all_have_fid = all(s["function_id"] is not None for s in slots)
    unique_spacings = set()
    sorted_addr_ints = sorted(int(a, 16) for a in addrs)
    for j in range(1, len(sorted_addr_ints)):
        unique_spacings.add(sorted_addr_ints[j] - sorted_addr_ints[j - 1])

    return {
        "base_address": hex(base_addr),
        "max_address": hex(max_addr),
        "table_name": table_name,
        "segment": segment,
        "slot_width": slot_width,
        "total_slot_count": total_slot_count,
        "populated_slot_count": len(populated_indices),
        "null_slots": null_slot_indices,
        "has_vtable_candidate": has_vtable_candidate,
        "all_targets_are_functions": all_have_fid,
        "has_uniform_spacing": len(unique_spacings) <= 1,
        "has_ida_symbol": table_name is not None,
        "populated_indices": sorted(populated_indices),
        "slots": slots,
    }


# ---------------------------------------------------------------------------
# Internal: false-positive filtering
# ---------------------------------------------------------------------------

def _filter_tables(
    tables: list[dict],
    db_path: str,
    min_slots: int = 3,
) -> list[dict]:
    """Remove false positives from candidate tables."""
    com_indexed: set[str] = set()
    winrt_indexed: set[str] = set()
    library_funcs: set[str] = set()

    try:
        from .com_index import get_com_index
        ci = get_com_index()
        if ci:
            for server in ci.servers.values():
                for iface in server.interfaces:
                    for method in iface.methods:
                        com_indexed.add(method.name)
    except Exception:
        pass

    try:
        from .winrt_index import get_winrt_index
        wi = get_winrt_index()
        if wi:
            for server in wi.servers.values():
                for iface in server.interfaces:
                    for method in iface.methods:
                        winrt_indexed.add(method.name)
    except Exception:
        pass

    try:
        from .function_index import load_function_index_for_db, is_library_function
        fi = load_function_index_for_db(db_path)
        if fi:
            for name, entry in fi.items():
                if is_library_function(entry):
                    library_funcs.add(name)
    except Exception:
        pass

    result = []
    for table in tables:
        slot_funcs = {s["function_name"] for s in table["slots"]}

        if table.get("has_vtable_candidate"):
            if slot_funcs.issubset(com_indexed | winrt_indexed):
                continue
            if table["segment"] == ".rdata":
                continue

        non_library = slot_funcs - library_funcs
        if not non_library:
            continue

        table_name = (table.get("table_name") or "").lower()
        if any(skip in table_name for skip in (
            "__guard_", "__security_", "_fptr", "_CxxThrowException",
            "stru_", "off_",
        )):
            if table["segment"] == ".rdata":
                continue

        if table["populated_slot_count"] < min_slots:
            if not table.get("table_name"):
                continue
            signals = [
                table.get("all_targets_are_functions", False),
                table.get("has_uniform_spacing", False),
                table["segment"] == ".data",
            ]
            if sum(signals) < 2:
                continue

        result.append(table)

    return result


# ---------------------------------------------------------------------------
# Internal: dispatcher identification
# ---------------------------------------------------------------------------

def _find_dispatchers(
    tables: list[dict],
    db_path: str,
) -> dict[str, list[DispatchSite]]:
    """Find dispatcher functions for each table via xref lookup.

    Returns mapping: base_address (hex) -> list of DispatchSite.
    """
    dispatchers: dict[str, list[DispatchSite]] = defaultdict(list)

    named_tables = {
        t["table_name"]: t["base_address"]
        for t in tables
        if t.get("table_name")
    }

    if not named_tables:
        return dict(dispatchers)

    with open_individual_analysis_db(db_path) as db:
        for table_name, base_addr in named_tables.items():
            try:
                rows = db.execute_safe_select(
                    "SELECT source_id, target_name FROM function_xrefs "
                    "WHERE target_name = ? AND direction = 'outbound'",
                    (table_name,),
                )
            except Exception:
                rows = []

            seen_ids: set[int] = set()
            for row in rows:
                src_id = row["source_id"]
                if src_id is None or src_id in seen_ids:
                    continue
                seen_ids.add(src_id)

                func = db.get_function_by_id(src_id)
                if func is None:
                    continue

                site = DispatchSite(
                    function_name=func.function_name,
                    function_id=func.function_id,
                    decompiled_code=func.decompiled_code,
                    assembly_code=func.assembly_code,
                    outbound_xrefs=_parse_json_safe(
                        func.simple_outbound_xrefs
                    ) or [],
                )
                dispatchers[base_addr].append(site)

    return dict(dispatchers)


def _parse_int_literal(value: str) -> int:
    """Parse a decimal or hexadecimal integer literal from decompiled code."""
    cleaned = value.rstrip("uUlLiI")
    return int(cleaned, 16 if cleaned.lower().startswith("0x") else 10)


def _candidate_dispatch_helper_names(site: DispatchSite) -> list[str]:
    """Return helper names called by a dispatcher site, preserving order."""
    names: list[str] = []
    for xref in site.outbound_xrefs or []:
        name = xref.get("function_name") or xref.get("target_name")
        if name and name not in names:
            names.append(name)

    code = site.decompiled_code if has_real_decompiled(site.decompiled_code) else ""
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_@$?]*)\s*\(", code):
        name = match.group(1)
        if name in {"if", "for", "while", "switch", "return", "sizeof"}:
            continue
        if name and name not in names:
            names.append(name)
    return names


def _infer_index_policy_from_code(
    code: str,
    source_function: str,
) -> Optional[DispatchIndexPolicy]:
    """Infer sparse indexed-dispatch behavior from decompiled helper code."""
    if not has_real_decompiled(code):
        return None

    array_access = re.search(
        r"\*\s*\(_QWORD\s*\*\)\s*\([^)]*\+\s*8(?:LL)?\s*\*\s*([A-Za-z_]\w*)\)",
        code,
    )
    if not array_access:
        return None

    index_var = array_access.group(1)
    evidence = [f"indexed table access via {index_var}"]
    max_slots: list[int] = []
    remapped_ranges: list[dict[str, int]] = []

    bound_pattern = rf"\b{re.escape(index_var)}\s*>\s*(0x[0-9A-Fa-f]+|[0-9]+)[uUlLiI]*"
    for match in re.finditer(bound_pattern, code):
        max_slots.append(_parse_int_literal(match.group(1)))
        evidence.append(f"upper-bound compare {index_var} > {match.group(1)}")

    inclusive_pattern = rf"\b{re.escape(index_var)}\s*<=\s*(0x[0-9A-Fa-f]+|[0-9]+)[uUlLiI]*"
    for match in re.finditer(inclusive_pattern, code):
        max_slots.append(_parse_int_literal(match.group(1)))
        evidence.append(f"inclusive-bound compare {index_var} <= {match.group(1)}")

    exclusive_patterns = [
        (rf"\b{re.escape(index_var)}\s*<\s*(0x[0-9A-Fa-f]+|[0-9]+)[uUlLiI]*", "exclusive-bound compare"),
        (rf"\b{re.escape(index_var)}\s*>=\s*(0x[0-9A-Fa-f]+|[0-9]+)[uUlLiI]*", "reject-on-bound compare"),
    ]
    for pattern, label in exclusive_patterns:
        for match in re.finditer(pattern, code):
            bound = _parse_int_literal(match.group(1))
            if bound > 0:
                max_slots.append(bound - 1)
                evidence.append(f"{label} {index_var} vs {match.group(1)}")

    remap_pattern = (
        rf"\(\s*unsigned\s+__int16\s*\)\s*\(\s*{re.escape(index_var)}\s*\+\s*"
        r"(0x[0-9A-Fa-f]+|[0-9]+)[uUlLiI]*\s*\)\s*<=\s*"
        r"(0x[0-9A-Fa-f]+|[0-9]+)[uUlLiI]*"
    )
    for match in re.finditer(remap_pattern, code):
        offset = _parse_int_literal(match.group(1))
        span = _parse_int_literal(match.group(2))
        add_match = re.search(
            rf"\b{re.escape(index_var)}\s*\+=\s*(0x[0-9A-Fa-f]+|[0-9]+)[uUlLiI]*",
            code[match.end():],
        )
        if not add_match:
            continue
        addend = _parse_int_literal(add_match.group(1))
        source_start = (-offset) & 0xFFFF
        source_end = (source_start + span) & 0xFFFF
        mapped_start = (source_start + addend) & 0xFFFF
        mapped_end = (source_end + addend) & 0xFFFF
        mapped_max = max(mapped_start, mapped_end)
        max_slots.append(mapped_max)
        remapped_ranges.append({
            "source_start": source_start,
            "source_end": source_end,
            "mapped_start": mapped_start,
            "mapped_end": mapped_end,
        })
        evidence.append(
            f"16-bit remap {index_var}+{offset} <= {span}; {index_var}+={addend}"
        )

    if not max_slots:
        return None

    default_slot = 0 if re.search(r"return\s+\*\s*\(_QWORD\s*\*\)\s*[A-Za-z_]\w*", code) else None
    if default_slot is not None:
        evidence.append("default slot fallback")

    return DispatchIndexPolicy(
        source_function=source_function,
        max_reachable_slot=max(max_slots),
        default_slot=default_slot,
        confidence="inferred_from_decompiled_code",
        evidence=evidence,
        remapped_ranges=remapped_ranges,
    )


def _infer_index_policy_for_sites(
    db_path: Optional[str],
    sites: list[DispatchSite],
) -> Optional[DispatchIndexPolicy]:
    """Infer an indexed-dispatch policy from dispatchers and their helpers."""
    for site in sites:
        site_code = site.decompiled_code if has_real_decompiled(site.decompiled_code) else ""
        direct = _infer_index_policy_from_code(
            site_code, site.function_name or "dispatcher"
        )
        if direct:
            return direct

    if not db_path:
        return None

    helper_names: list[str] = []
    for site in sites:
        for name in _candidate_dispatch_helper_names(site):
            if name != site.function_name and name not in helper_names:
                helper_names.append(name)

    with open_individual_analysis_db(db_path) as db:
        for helper_name in helper_names:
            try:
                matches = db.get_function_by_name(helper_name)
            except Exception:
                matches = []
            for func in matches:
                func_code = func.decompiled_code if has_real_decompiled(func.decompiled_code) else ""
                policy = _infer_index_policy_from_code(
                    func_code, func.function_name or helper_name
                )
                if policy:
                    return policy
    return None


def _merge_indexed_dispatch_extensions(
    tables: list[dict],
    dispatchers: dict[str, list[DispatchSite]],
    db_path: Optional[str] = None,
    diagnostics: Optional[list[dict[str, Any]]] = None,
) -> list[dict]:
    """Merge sparse fragments for tables with inferred index policies."""
    if not tables:
        return []

    ordered = sorted(tables, key=lambda t: int(t["base_address"], 16))
    consumed: set[int] = set()
    merged: list[dict] = []

    for i, table in enumerate(ordered):
        if i in consumed:
            continue

        base = int(table["base_address"], 16)
        width = table.get("slot_width", 8)
        sites = dispatchers.get(table["base_address"], [])
        policy = None
        if table.get("table_name") and sites:
            policy = _infer_index_policy_for_sites(db_path, sites)

        if policy:
            table["index_policy"] = policy.to_dict()
            if diagnostics is not None:
                diagnostics.append({
                    "event": "index_policy_inferred",
                    "table": table.get("table_name"),
                    "base_address": table.get("base_address"),
                    "policy": policy.to_dict(),
                })

            for j in range(i + 1, len(ordered)):
                other = ordered[j]
                if other.get("table_name"):
                    if diagnostics is not None:
                        diagnostics.append({
                            "event": "merge_stop_named_table",
                            "table": table.get("table_name"),
                            "next_table": other.get("table_name"),
                            "next_base_address": other.get("base_address"),
                        })
                    break
                if other.get("segment") != table.get("segment"):
                    continue
                other_base = int(other["base_address"], 16)
                if other_base <= base:
                    continue
                rel = other_base - base
                if rel % width != 0:
                    continue
                first_index = rel // width
                if first_index > policy.max_reachable_slot:
                    if diagnostics is not None:
                        diagnostics.append({
                            "event": "merge_stop_beyond_policy",
                            "table": table.get("table_name"),
                            "fragment_base_address": other.get("base_address"),
                            "first_index": first_index,
                            "max_reachable_slot": policy.max_reachable_slot,
                        })
                    break

                consumed.add(j)
                for slot in other.get("slots", []):
                    slot = dict(slot)
                    slot["index"] = (int(slot["source_ea"], 16) - base) // width
                    table["slots"].append(slot)
                if diagnostics is not None:
                    diagnostics.append({
                        "event": "fragment_merged",
                        "table": table.get("table_name"),
                        "fragment_base_address": other.get("base_address"),
                        "first_index": first_index,
                        "slot_count": other.get("populated_slot_count", 0),
                    })

            _recompute_table_slot_metadata(table)

        merged.append(table)

    return merged


def _merge_rr_dispatch_extensions(
    tables: list[dict],
    dispatchers: dict[str, list[DispatchSite]],
) -> list[dict]:
    """Backward-compatible wrapper for indexed sparse dispatch merging."""
    return _merge_indexed_dispatch_extensions(tables, dispatchers, db_path=None)


def _recompute_table_slot_metadata(table: dict) -> None:
    """Recompute slot counts/null slots after merging table fragments."""
    slots = table.get("slots", [])
    if not slots:
        return

    base = int(table["base_address"], 16)
    width = table.get("slot_width", 8)
    max_addr = max(int(s["source_ea"], 16) for s in slots)
    populated = sorted({int(s["index"]) for s in slots})
    total = (max_addr - base) // width + 1

    table["max_address"] = hex(max_addr)
    table["total_slot_count"] = total
    table["populated_slot_count"] = len(populated)
    table["populated_indices"] = populated
    table["null_slots"] = sorted(set(range(total)) - set(populated))
    table["slots"].sort(key=lambda s: (int(s["index"]), s["function_name"]))


# ---------------------------------------------------------------------------
# Internal: co-indexed table detection
# ---------------------------------------------------------------------------

def _detect_co_indexed(tables: list[dict]) -> dict[str, list[str]]:
    """Find tables that share the same populated slot index pattern.

    Returns mapping: base_address -> list of other base_addresses with
    matching populated_indices.
    """
    index_to_addrs: dict[tuple[int, ...], list[str]] = defaultdict(list)
    for t in tables:
        key = tuple(t["populated_indices"])
        index_to_addrs[key].append(t["base_address"])

    co_indexed: dict[str, list[str]] = {}
    for key, addrs in index_to_addrs.items():
        if len(addrs) > 1:
            for addr in addrs:
                co_indexed[addr] = [a for a in addrs if a != addr]

    return co_indexed


def _table_debug_summary(table: dict) -> dict[str, Any]:
    """Compact, JSON-safe summary for discovery diagnostics."""
    return {
        "name": table.get("table_name"),
        "base_address": table.get("base_address"),
        "max_address": table.get("max_address"),
        "segment": table.get("segment"),
        "slot_width": table.get("slot_width"),
        "total_slot_count": table.get("total_slot_count"),
        "populated_slot_count": table.get("populated_slot_count"),
        "populated_indices": table.get("populated_indices", []),
        "has_ida_symbol": table.get("has_ida_symbol", False),
        "has_index_policy": bool(table.get("index_policy")),
        "index_policy": table.get("index_policy"),
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def discover_dispatch_tables(
    db_path: str,
    *,
    seeds: Optional[list[str]] = None,
    max_tables: Optional[int] = None,
    min_slots: int = 3,
    max_gap_slots: int = 2,
    include_diagnostics: bool = False,
) -> dict[str, Any]:
    """Discover internal dispatch tables from an analysis DB.

    Scans ``inbound_xrefs`` for Data/Offset references from ``.data`` and
    ``.rdata`` segments, groups contiguous addresses into candidate tables,
    filters false positives, identifies dispatchers via xref lookup, and
    detects co-indexed table sets.

    Returns a dict with ``status: "ok"`` and ``dispatch_tables`` list of
    :class:`DispatchTable` dicts.  All semantic interpretation (table
    purpose, attacker model, parallel-family pairing) is left to the AI.

    Args:
        db_path: Path to the individual analysis database.
        seeds: Optional list of known table symbol names to prioritize.
        max_tables: Maximum number of tables to return (None = all).
        min_slots: Minimum populated slots for a candidate table.
        max_gap_slots: Maximum gap in slot indices before splitting.
        include_diagnostics: Include discovery provenance and merge rationale.

    Returns:
        Dict with ``status``, ``module``, ``dispatch_tables``.
    """
    slot_width = _detect_slot_width(db_path)
    diagnostics: dict[str, Any] | None = None
    merge_diagnostics: list[dict[str, Any]] = []

    _log.info("Scanning inbound_xrefs for data-segment function pointers...")
    data_refs = _extract_data_xrefs(db_path)
    _log.info("Found %d unique data-reference addresses", len(data_refs))

    raw_tables = _group_into_tables(
        data_refs,
        slot_width=slot_width,
        max_gap_slots=max_gap_slots,
        min_slots=1,
    )
    _log.info("Grouped into %d candidate tables", len(raw_tables))

    raw_dispatchers = _find_dispatchers(raw_tables, db_path)
    merged_tables = _merge_indexed_dispatch_extensions(
        raw_tables,
        raw_dispatchers,
        db_path=db_path,
        diagnostics=merge_diagnostics if include_diagnostics else None,
    )

    filtered = _filter_tables(merged_tables, db_path, min_slots=min_slots)
    _log.info("After filtering: %d tables", len(filtered))

    dispatchers = _find_dispatchers(filtered, db_path)
    co_indexed = _detect_co_indexed(filtered)

    module_name = ""
    try:
        with open_individual_analysis_db(db_path) as db:
            fi = db.get_file_info()
            if fi:
                module_name = fi.file_name or ""
    except Exception:
        pass

    result_tables: list[DispatchTable] = []
    for t in filtered:
        base = t["base_address"]
        table_id = f"{module_name}:{base}" if module_name else base

        sites = dispatchers.get(base, [])

        dt = DispatchTable(
            table_id=table_id,
            name=t.get("table_name"),
            address=base,
            slot_width=t["slot_width"],
            slot_count=t["total_slot_count"],
            segment=t["segment"],
            structural_signals={
                "has_ida_symbol": t.get("has_ida_symbol", False),
                "slot_count": t["populated_slot_count"],
                "has_uniform_spacing": t.get("has_uniform_spacing", False),
                "all_targets_are_functions": t.get(
                    "all_targets_are_functions", False
                ),
                "in_data_segment": t["segment"] == ".data",
                "in_rdata_segment": t["segment"] == ".rdata",
                "has_known_dispatcher": len(sites) > 0,
                "co_indexed_table_count": len(co_indexed.get(base, [])),
                "has_index_policy": bool(t.get("index_policy")),
                "index_policy": t.get("index_policy"),
            },
            dispatch_sites=sites,
            slots=[
                DispatchSlot(
                    index=s["index"],
                    function_name=s["function_name"],
                    function_id=s["function_id"],
                    signature=s["signature"],
                    source_ea=s["source_ea"],
                )
                for s in t["slots"]
            ],
            co_indexed_tables=co_indexed.get(base, []),
            null_slots=t.get("null_slots", []),
        )
        result_tables.append(dt)

    if seeds:
        seed_set = set(s.lower() for s in seeds)
        result_tables = [
            dt for dt in result_tables
            if (dt.name and dt.name.lower() in seed_set)
            or any(
                site.function_name and site.function_name.lower() in seed_set
                for site in dt.dispatch_sites
            )
        ]
        result_tables.sort(
            key=lambda dt: (
                0 if dt.name and dt.name.lower() in seed_set else 1,
                -dt.structural_signals.get("slot_count", 0),
            )
        )

    if max_tables is not None:
        result_tables = result_tables[:max_tables]

    if include_diagnostics:
        diagnostics = {
            "data_ref_count": len(data_refs),
            "raw_table_count": len(raw_tables),
            "merged_table_count": len(merged_tables),
            "filtered_table_count": len(filtered),
            "raw_tables": [_table_debug_summary(t) for t in raw_tables],
            "merged_tables": [_table_debug_summary(t) for t in merged_tables],
            "filtered_tables": [_table_debug_summary(t) for t in filtered],
            "merge_events": merge_diagnostics,
        }

    result = {
        "status": "ok",
        "module": module_name,
        "slot_width": slot_width,
        "total_tables_discovered": len(result_tables),
        "dispatch_tables": [dt.to_dict() for dt in result_tables],
    }
    if diagnostics is not None:
        result["diagnostics"] = diagnostics
    return result


def resolve_dispatch_slots(
    db_path: str,
    table_address: str,
    slot_width: int = 8,
) -> list[DispatchSlot]:
    """Resolve all function pointers at a known table address.

    Lower-level API for when the table address is already known (e.g.,
    from IDA or prior discovery).  Returns raw slot data.
    """
    data_refs = _extract_data_xrefs(db_path)

    base = int(table_address, 16)
    slots: list[DispatchSlot] = []

    for ea_hex, entries in data_refs.items():
        ea = int(ea_hex, 16)
        if ea < base:
            continue
        offset = ea - base
        if offset % slot_width != 0:
            continue
        index = offset // slot_width
        if index > 1000:
            break

        for entry in entries:
            slots.append(DispatchSlot(
                index=index,
                function_name=entry["function_name"],
                function_id=entry["function_id"],
                signature=entry.get("function_signature", ""),
                source_ea=ea_hex,
            ))

    slots.sort(key=lambda s: s.index)
    return slots


def find_dispatch_sites(
    db_path: str,
    table_address: Optional[str] = None,
    seeds: Optional[list[str]] = None,
) -> list[DispatchSite]:
    """Find functions that reference a dispatch table.

    Uses xref lookup by table symbol name.  If ``table_address`` is
    provided, searches for xrefs to tables at that address.  If ``seeds``
    is provided, searches for xrefs to those symbol names.
    """
    result = discover_dispatch_tables(db_path, seeds=seeds)
    all_sites: list[DispatchSite] = []

    for table_dict in result.get("dispatch_tables", []):
        if table_address and table_dict.get("address") != table_address:
            continue
        for site_dict in table_dict.get("dispatch_sites", []):
            all_sites.append(DispatchSite(
                function_name=site_dict["function_name"],
                function_id=site_dict["function_id"],
                decompiled_code=site_dict.get("decompiled_code"),
                assembly_code=site_dict.get("assembly_code"),
                outbound_xrefs=site_dict.get("outbound_xrefs", []),
            ))

    return all_sites


def emit_handlers_for_tables(
    tables: list[dict],
    policy: Optional[dict] = None,
) -> list[dict]:
    """Emit handler JSON compatible with scanner ``--handlers`` /
    ``--roots-file`` format.

    Takes the ``dispatch_tables`` list from :func:`discover_dispatch_tables`
    output and produces a flat list of handler dicts suitable for
    ``prepare_context.py --roots-file``.

    Args:
        tables: List of dispatch table dicts (from discovery output).
        policy: Optional filtering policy (not used currently).

    Returns:
        List of handler dicts with structural dispatch metadata.
    """
    handlers: list[dict] = []
    seen: set[str] = set()

    for table in tables:
        table_addr = table.get("address", "")
        table_symbol = table.get("name")

        dispatcher_name = None
        sites = table.get("dispatch_sites", [])
        if sites:
            dispatcher_name = sites[0].get("function_name")

        for slot in table.get("slots", []):
            fname = slot.get("function_name", "")
            if not fname or fname in seen:
                continue
            seen.add(fname)

            handlers.append({
                "function_name": fname,
                "function_id": slot.get("function_id"),
                "role": "dispatch_handler",
                "dispatch_table_address": table_addr,
                "dispatch_table_symbol": table_symbol,
                "dispatch_slot_index": slot.get("index"),
                "dispatcher_function": dispatcher_name,
            })

    return handlers
