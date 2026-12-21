#!/usr/bin/env python3
"""Trace struct field lifetimes across function boundaries.

Deterministic on-demand tool. The AI scanner invokes this via Shell when
its cognition determines it needs a struct field lifecycle trace (where is
a field allocated, grown, read, freed across function boundaries).

All field-access detection is regex on assembly mnemonics (mov, add, sub
with [reg+offset] operands). Caller tracing is DB xref queries. No string
matching, no name-based inference, no heuristics.

Usage::

    python3 .claude/helpers/data_flow_tracer.py \\
        <db_path> --function "<function_name>" \\
        --field-offset 0x108 [--json]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from helpers.assembly_prefix import strip_ea_prefix
from helpers.errors import ErrorCode, emit_error, safe_parse_args
from helpers.individual_analysis_db import open_individual_analysis_db
from helpers.individual_analysis_db.records import parse_json_safe
from helpers.json_output import emit_json

PRODUCER = "data_flow_tracer.py"

# Regex patterns for struct field access in assembly.
# These match x86-64 memory operands in IDA Pro assembly format.
# IDA emits offsets as NNNh (hex with h suffix), NOT 0xNNN.
# Examples matched: "mov [rbx+600h], r12", "mov rax, [rbx+600h]"
# The patterns are deterministic ISA encodings, not heuristics.
_WRITE_RE = re.compile(
    r"^\s*mov\s+(?:qword ptr\s+|dword ptr\s+|word ptr\s+|byte ptr\s+)?"
    r"\[(?P<base>\w+)\+(?P<offset>[0-9a-fA-F]+h?)\]\s*,\s*(?P<src>[^;]+)",
    re.IGNORECASE,
)
_READ_RE = re.compile(
    r"^\s*mov\s+(?P<dst>\w+)\s*,\s*"
    r"(?:qword ptr\s+|dword ptr\s+|word ptr\s+|byte ptr\s+)?"
    r"\[(?P<base>\w+)\+(?P<offset>[0-9a-fA-F]+h?)\]",
    re.IGNORECASE,
)
_ADD_RE = re.compile(
    r"^\s*(?P<op>add|sub)\s+(?P<dst>\w+)\s*,\s*(?P<src>[^;]+)",
    re.IGNORECASE,
)


def _normalize_offset(offset_str: str) -> str:
    """Normalize a hex offset string to lowercase 0xNNN form.

    Handles both IDA format (``600h``) and C format (``0x600``).
    """
    if not offset_str:
        return "0x0"
    s = offset_str.lower().lstrip("+")
    if s.endswith("h"):
        s = "0x" + s[:-1]
    return s


def _find_field_writes(
    assembly_code: str, target_offset: str
) -> list[dict[str, Any]]:
    """Find all instructions that write to [reg+target_offset] in the assembly.

    Deterministic: regex on assembly mnemonics. No heuristics.
    """
    if not assembly_code or not isinstance(assembly_code, str):
        return []

    writes: list[dict[str, Any]] = []
    target_norm = _normalize_offset(target_offset)

    for line in assembly_code.splitlines():
        line = strip_ea_prefix(line)
        match = _WRITE_RE.match(line)
        if match:
            offset = _normalize_offset(match.group("offset") or "0x0")
            if offset == target_norm:
                writes.append({
                    "instruction": line.strip(),
                    "base_register": match.group("base"),
                    "offset": offset,
                    "source": match.group("src").strip(),
                    "operation": "write",
                })

    return writes


def _find_field_reads(
    assembly_code: str, target_offset: str
) -> list[dict[str, Any]]:
    """Find all instructions that read from [reg+target_offset] in the assembly.

    Deterministic: regex on assembly mnemonics. No heuristics.
    """
    if not assembly_code or not isinstance(assembly_code, str):
        return []

    reads: list[dict[str, Any]] = []
    target_norm = _normalize_offset(target_offset)

    for line in assembly_code.splitlines():
        line = strip_ea_prefix(line)
        match = _READ_RE.match(line)
        if match:
            offset = _normalize_offset(match.group("offset") or "0x0")
            if offset == target_norm:
                reads.append({
                    "instruction": line.strip(),
                    "base_register": match.group("base"),
                    "offset": offset,
                    "destination": match.group("dst"),
                    "operation": "read",
                })

    return reads


def _find_field_arithmetic(
    assembly_code: str, target_offset: str
) -> list[dict[str, Any]]:
    """Find add/sub operations on the field value (growth/decay patterns).

    This detects instructions like 'add ecx, r12d' where the register holds
    a value derived from the field. The AI determines if this is a growth
    pattern (linear vs geometric) — this function only records the facts.
    """
    if not assembly_code or not isinstance(assembly_code, str):
        return []

    # We look for add/sub instructions near reads of the target field.
    # The AI reasons about whether these constitute growth patterns.
    arithmetic: list[dict[str, Any]] = []
    lines = [strip_ea_prefix(ln) for ln in assembly_code.splitlines()]
    target_norm = _normalize_offset(target_offset)

    for i, line in enumerate(lines):
        read_match = _READ_RE.match(line)
        if read_match:
            offset = _normalize_offset(read_match.group("offset") or "0x0")
            if offset == target_norm:
                dst_reg = read_match.group("dst")
                # Look ahead 5 lines for add/sub on the destination register
                for j in range(i + 1, min(i + 6, len(lines))):
                    add_match = _ADD_RE.match(lines[j])
                    if add_match and add_match.group("dst").lower() == dst_reg.lower():
                        arithmetic.append({
                            "read_instruction": line.strip(),
                            "arithmetic_instruction": lines[j].strip(),
                            "register": dst_reg,
                            "operation": add_match.group("op"),
                            "source": add_match.group("src").strip(),
                            "offset": offset,
                        })

    return arithmetic


def _find_callers(db, function_name: str) -> list[str]:
    """Find all functions that call the target function.

    Uses simple_inbound_xrefs from the DB. Deterministic DB query.
    """
    matches = db.get_function_by_name(function_name)
    if not matches:
        return []

    func = matches[0]
    inbound = parse_json_safe(func.simple_inbound_xrefs) or []
    if not isinstance(inbound, list):
        return []

    callers: list[str] = []
    for xref in inbound:
        if isinstance(xref, dict):
            name = xref.get("function_name", xref.get("name", ""))
            if name:
                callers.append(name)
        elif isinstance(xref, str):
            callers.append(xref)

    return callers


def _find_callees(db, function_name: str) -> list[str]:
    """Find all functions called by the target function.

    Uses simple_outbound_xrefs from the DB. Deterministic DB query.
    """
    matches = db.get_function_by_name(function_name)
    if not matches:
        return []

    func = matches[0]
    outbound = parse_json_safe(func.simple_outbound_xrefs) or []
    if not isinstance(outbound, list):
        return []

    callees: list[str] = []
    for xref in outbound:
        if isinstance(xref, dict):
            name = xref.get("function_name", xref.get("name", ""))
            if name:
                callees.append(name)
        elif isinstance(xref, str):
            callees.append(xref)

    return callees


def trace_field_lifecycle(
    db_path: str, function_name: str, field_offset: str
) -> dict[str, Any]:
    """Trace a struct field's lifecycle across function boundaries.

    Returns the field's writers, readers, arithmetic operations, callers,
    and callees. The AI uses this to understand where a buffer is
    allocated, how it grows, and where it is freed.

    Deterministic: DB queries + assembly regex. No heuristics.
    """
    with open_individual_analysis_db(db_path) as db:
        matches = db.get_function_by_name(function_name)
        if not matches:
            return {
                "function": function_name,
                "field_offset": field_offset,
                "error": f"Function '{function_name}' not found in DB",
            }

        func = matches[0]
        assembly_code = func.assembly_code or ""

        writers = _find_field_writes(assembly_code, field_offset)
        readers = _find_field_reads(assembly_code, field_offset)
        arithmetic = _find_field_arithmetic(assembly_code, field_offset)
        callers = _find_callers(db, function_name)
        callees = _find_callees(db, function_name)

        return {
            "function": function_name,
            "field_offset": field_offset,
            "lifecycle": {
                "writers": writers,
                "readers": readers,
                "arithmetic_operations": arithmetic,
            },
            "callers": callers,
            "callees": callees,
        }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Trace struct field lifetimes across function boundaries"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument("--function", required=True, help="Function name to trace")
    parser.add_argument(
        "--field-offset",
        required=True,
        help="Hex offset of the struct field (e.g., 0x108)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = safe_parse_args(parser)

    if not args.json:
        parser.error("--json is required for this tool")

    db_path = args.db_path
    if not Path(db_path).exists():
        emit_error(f"Database not found: {db_path}", ErrorCode.NOT_FOUND)

    result = trace_field_lifecycle(db_path, args.function, args.field_offset)
    emit_json(result)


if __name__ == "__main__":
    main()
