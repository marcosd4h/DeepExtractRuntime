#!/usr/bin/env python3
"""Module-wide struct field lifecycle tracer.

Given a DB path and a field offset, scans ALL functions in the module's
assembly for writes, reads, and NULL-assignments to ``[reg+offset]``.
Returns a unified lifecycle graph showing which functions write, read,
or NULL the field — enabling the scanner to verify whether a buffer
pointer persists across function calls or is reset between calls.

Deterministic: ISA-level regex on assembly mnemonics. No heuristics,
no LLM reasoning, no function-name inference.

Usage::

    python3 .claude/helpers/field_lifecycle_tracer.py <db_path> \\
        --field-offset 0x600 --json
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from helpers.assembly_prefix import strip_ea_prefix
from helpers.cache import cache_result, get_cached
from helpers.errors import (
    ErrorCode,
    ScriptError,
    db_error_handler,
    emit_error,
    safe_parse_args,
)
from helpers.individual_analysis_db import open_individual_analysis_db
from helpers.json_output import emit_json

PRODUCER = "field_lifecycle_tracer.py"

# Regex patterns for struct field access in IDA Pro assembly format.
# IDA emits offsets as NNNh (hex with h suffix), NOT 0xNNN.
# These are deterministic ISA encodings (Intel SDM memory operand syntax).

# Memory operand size prefix (optional, IDA emits for non-default sizes).
_SIZE_PREFIX = r"(?:qword ptr\s+|dword ptr\s+|word ptr\s+|byte ptr\s+)?"

# Memory operand: [base+offset]
_MEM_OPERAND = r"\[(?P<base>\w+)\+(?P<offset>[0-9a-fA-F]+h?)\]"

# MOV store: mov [mem], src  (write only)
_WRITE_RE = re.compile(
    rf"^\s*mov\s+{_SIZE_PREFIX}{_MEM_OPERAND}\s*,\s*(?P<src>[^;]+)",
    re.IGNORECASE,
)

# MOV load: mov dst, [mem]  (read only)
_READ_RE = re.compile(
    rf"^\s*mov\s+(?P<dst>\w+)\s*,\s*{_SIZE_PREFIX}{_MEM_OPERAND}",
    re.IGNORECASE,
)

# Read-modify-write instructions where [mem] is the DESTINATION (first operand).
# These both read AND write the memory operand.
# Intel syntax: op [mem], src  -> [mem] is read and written
# Examples: add [rbx+548h], edi / lock xadd [rbx+14h], eax / lock cmpxchg [rsi+E0h], ebx
_RMW_DST_RE = re.compile(
    rf"^\s*(?:lock\s+)?"
    rf"(?:add|sub|adc|sbb|and|or|xor|not|neg|inc|dec|xadd|cmpxchg)"
    rf"\s+{_SIZE_PREFIX}{_MEM_OPERAND}"
    rf"(?:\s*,\s*(?P<src>[^;]+))?",
    re.IGNORECASE,
)

# Instructions where [mem] is the SOURCE (second operand), read only.
# Examples: cmp [rbx+548h], edi / test [rbx+548h], eax
# Also matches movzx/movsx dst, [mem] which are reads (not covered by _READ_RE
# because those mnemonics are not 'mov').
# NOTE: lea is excluded — it computes an address without dereferencing memory.
_MEM_SRC_RE = re.compile(
    rf"^\s*(?:cmp|test|movzx|movsx)\s+(?P<dst>\w+)\s*,\s*"
    rf"{_SIZE_PREFIX}{_MEM_OPERAND}",
    re.IGNORECASE,
)

# XOR reg, reg — the standard x86 idiom for zeroing a register.
_XOR_SELF_RE = re.compile(
    r"^\s*xor\s+(?P<reg>\w+),\s*(?P=reg)\b",
    re.IGNORECASE,
)

# MOV reg, 0 — direct zero assignment.
_MOV_ZERO_RE = re.compile(
    r"^\s*mov\s+(?P<reg>\w+)\s*,\s*0\b",
    re.IGNORECASE,
)

# Any instruction that writes to a register (mov, lea, xor, and, or, etc.)
# used to detect the most recent assignment when scanning backwards.
_REG_ASSIGN_RE = re.compile(
    r"^\s*(?:mov|lea|xor|and|or|add|sub|sar|shl|shr|movzx|movsx|cmov\w+)\s+"
    r"(?P<dst>\w+)\s*,",
    re.IGNORECASE,
)

# Instructions to skip when scanning for "next real instruction".
_SKIP_RE = re.compile(
    r"^\s*(?:;|//|loc_|sub_|proc_|endp|\s*$)",
    re.IGNORECASE,
)


def _normalize_offset(offset_str: str) -> str:
    """Normalize a hex offset string to canonical lowercase ``0xNNN`` form.

    Handles IDA format (``600h``, ``0A18h``) and C format (``0x600``,
    ``0xA18``). Integer canonicalization strips leading-zero padding so
    ``0A18h`` and ``0xA18`` both become ``0xa18`` (not ``0x0a18``).
    """
    if not offset_str:
        return "0x0"
    s = offset_str.lower().lstrip("+")
    if s.endswith("h"):
        s = s[:-1]
    if s.startswith("0x"):
        s = s[2:]
    if not s:
        raise ScriptError(
            f"Invalid field offset: {offset_str!r}",
            ErrorCode.INVALID_ARGS,
        )
    try:
        return hex(int(s, 16))
    except ValueError as exc:
        raise ScriptError(
            f"Invalid field offset: {offset_str!r}",
            ErrorCode.INVALID_ARGS,
        ) from exc


def _normalize_register(reg: str) -> str:
    """Normalize a register name to its 64-bit form.

    IDA uses different names for sub-registers: ``r12d`` (32-bit),
    ``r12w`` (16-bit), ``r12b`` (8-bit). For lifecycle tracing, we
    need to match writes to ``r12d`` with reads of ``r12`` because
    writing to the 32-bit form zero-extends to the full 64-bit register
    (Intel SDM Vol 1, Section 3.4.1.1).

    Returns the 64-bit register name (e.g., ``r12`` for ``r12d``).
    """
    r = reg.lower()
    # Handle eXX -> rXX mapping (eax -> rax, ecx -> rcx, etc.)
    # These 32-bit registers don't have a 'd' suffix.
    _EXX_TO_RXX = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}
    if r in _EXX_TO_RXX:
        return "r" + r[1:]
    # Strip x86 architecture suffixes: d (32-bit), w (16-bit), b (8-bit)
    # for rNN registers (r12d -> r12, r8w -> r8, etc.)
    if r.endswith("d") or r.endswith("w") or r.endswith("b"):
        base = r[:-1]
        if base.startswith("r") and base[1:].isdigit():
            return base
    return r


def _is_null_write(
    src_value: str,
    asm_lines: list[str],
    write_line_idx: int,
) -> tuple[bool, str]:
    """Determine if a write instruction stores NULL (zero).

    A write is NULL if the source operand is:
    1. The literal ``0`` or ``0h``
    2. A register that was most recently assigned zero via ``xor reg, reg``
       or ``mov reg, 0``

    For case 2, scans backwards through the entire function's assembly
    from the write instruction to find the most recent assignment to
    the source register. This is a full backward scan, not a fixed
    window, because the zeroing instruction may be far from the write
    (verified: in UxpSslWaitForAscHandler, ``xor r12d, r12d`` is at
    line 13 and ``mov [rbx+600h], r12`` is at line 405).

    Returns ``(is_null, evidence)`` where evidence describes how NULL
    was determined.
    """
    src = src_value.strip()

    # Case 1: direct zero
    if src in ("0", "0h", "0x0"):
        return (True, f"direct zero: src={src}")

    # Case 2: register source — scan backwards for most recent assignment
    src_reg_64 = _normalize_register(src)
    for j in range(write_line_idx - 1, -1, -1):
        line = asm_lines[j]

        # Check for xor src_reg, src_reg (zeroing idiom)
        xm = _XOR_SELF_RE.match(line)
        if xm:
            xor_reg_64 = _normalize_register(xm.group("reg"))
            if xor_reg_64 == src_reg_64:
                return (True, f"register zeroed via xor at line {j}: {line.strip()}")

        # Check for mov src_reg, 0
        zm = _MOV_ZERO_RE.match(line)
        if zm:
            mov_reg_64 = _normalize_register(zm.group("reg"))
            if mov_reg_64 == src_reg_64:
                return (True, f"register set to 0 via mov at line {j}: {line.strip()}")

        # Check for any other assignment to src_reg (non-zero)
        am = _REG_ASSIGN_RE.match(line)
        if am:
            assign_reg_64 = _normalize_register(am.group("dst"))
            if assign_reg_64 == src_reg_64:
                # Found a non-zero assignment — the register is NOT zero
                return (False, f"register assigned non-zero at line {j}: {line.strip()}")

    # No assignment found — cannot determine
    return (False, "no assignment to source register found in function")


def _filter_by_base_register(
    entries: list[dict[str, Any]], base_filter: str | None
) -> list[dict[str, Any]]:
    """Keep entries whose base_register matches base_filter (exact, case-insensitive)."""
    if not base_filter:
        return entries
    return [
        e
        for e in entries
        if isinstance(e.get("base_register"), str)
        and e["base_register"].strip().lower() == base_filter
    ]


def trace_field_lifecycle(
    db_path: str,
    field_offset: str,
    *,
    base_register: str | None = None,
) -> dict[str, Any]:
    """Trace a struct field's lifecycle across all functions in the module.

    Scans every function with assembly_code in the DB for writes, reads,
    and NULL-assignments to ``[reg+field_offset]``.

    Deterministic: ISA-level regex on assembly mnemonics. No heuristics.

    When ``base_register`` is set, keep only entries whose recorded
    ``base_register`` matches case-insensitively (exact). A register filter
    is NOT a struct-type identity (DOC-56); results still set
    ``base_register_not_type_identity``.
    """
    target_norm = _normalize_offset(field_offset)
    base_filter = (
        base_register.strip().lower()
        if isinstance(base_register, str) and base_register.strip()
        else None
    )

    with open_individual_analysis_db(db_path) as db:
        all_funcs = db.get_all_functions()

        writers: list[dict[str, Any]] = []
        readers: list[dict[str, Any]] = []
        nullers: list[dict[str, Any]] = []

        for func in all_funcs:
            asm = func.assembly_code or ""
            if not asm or not isinstance(asm, str):
                continue

            func_name = func.function_name or ""
            asm_lines = [strip_ea_prefix(ln) for ln in asm.splitlines()]

            for i, line in enumerate(asm_lines):
                matched_write = False

                # Check for MOV writes: mov [mem], src
                wm = _WRITE_RE.match(line)
                if wm:
                    offset = _normalize_offset(wm.group("offset"))
                    if offset == target_norm:
                        src = wm.group("src").strip()
                        is_null, null_evidence = _is_null_write(
                            src, asm_lines, i
                        )
                        entry = {
                            "function": func_name,
                            "instruction": line.strip(),
                            "base_register": wm.group("base"),
                            "offset": offset,
                            "source_value": src,
                            "is_null": is_null,
                        }
                        if is_null:
                            entry["null_evidence"] = null_evidence
                            nullers.append(entry)
                        else:
                            writers.append(entry)
                    matched_write = True

                # Check for RMW writes: add/sub/and/or/xor/inc/dec/xadd/cmpxchg [mem], src
                # These are both reads AND writes of [mem].
                if not matched_write:
                    rmw = _RMW_DST_RE.match(line)
                    if rmw:
                        offset = _normalize_offset(rmw.group("offset"))
                        if offset == target_norm:
                            src = rmw.group("src")
                            src = src.strip() if src else ""
                            is_null, null_evidence = _is_null_write(
                                src, asm_lines, i
                            ) if src else (False, "unary RMW (inc/dec/not/neg)")
                            entry = {
                                "function": func_name,
                                "instruction": line.strip(),
                                "base_register": rmw.group("base"),
                                "offset": offset,
                                "source_value": src,
                                "is_null": is_null,
                                "access_type": "read_modify_write",
                            }
                            if is_null:
                                entry["null_evidence"] = null_evidence
                                nullers.append(entry)
                            else:
                                writers.append(entry)
                            # RMW also reads the field
                            readers.append({
                                "function": func_name,
                                "instruction": line.strip(),
                                "base_register": rmw.group("base"),
                                "offset": offset,
                                "destination": "(rmw)",
                                "access_type": "read_modify_write",
                            })
                            matched_write = True

                # Check for reads (MOV load or CMP/TEST/MOVZX/MOVSX/LEA)
                if not matched_write:
                    rm = _READ_RE.match(line)
                    if rm:
                        offset = _normalize_offset(rm.group("offset"))
                        if offset == target_norm:
                            readers.append({
                                "function": func_name,
                                "instruction": line.strip(),
                                "base_register": rm.group("base"),
                                "offset": offset,
                                "destination": rm.group("dst"),
                            })
                    else:
                        ms = _MEM_SRC_RE.match(line)
                        if ms:
                            offset = _normalize_offset(ms.group("offset"))
                            if offset == target_norm:
                                readers.append({
                                    "function": func_name,
                                    "instruction": line.strip(),
                                    "base_register": ms.group("base"),
                                    "offset": offset,
                                    "destination": ms.group("dst"),
                                    "access_type": "compare_or_extend",
                                })

        writers = _filter_by_base_register(writers, base_filter)
        readers = _filter_by_base_register(readers, base_filter)
        nullers = _filter_by_base_register(nullers, base_filter)

        result: dict[str, Any] = {
            "field_offset": target_norm,
            "total_functions_scanned": len(all_funcs),
            "writers": writers,
            "readers": readers,
            "nullers": nullers,
            "summary": {
                "writer_count": len(writers),
                "reader_count": len(readers),
                "nuller_count": len(nullers),
                "writer_functions": sorted(set(w["function"] for w in writers)),
                "reader_functions": sorted(set(r["function"] for r in readers)),
                "nuller_functions": sorted(set(n["function"] for n in nullers)),
            },
            # DOC-56 honesty flags: offset-only queries are cross-type;
            # base-register filtering is not struct-type identity.
            "offset_only_cross_type": base_filter is None,
        }
        if base_filter is not None:
            result["base_register_filter"] = base_filter
            result["base_register_not_type_identity"] = True
        return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Module-wide struct field lifecycle tracer"
    )
    parser.add_argument("db_path", help="Path to the individual analysis database")
    parser.add_argument(
        "--field-offset",
        required=True,
        help="Hex offset of the struct field (e.g., 0x600 or 600h)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--no-cache", action="store_true", help="Bypass cache")
    parser.add_argument(
        "--base-register",
        default=None,
        help=(
            "Optional exact base-register filter (case-insensitive), e.g. rbx. "
            "Not a struct-type identity; results still set "
            "base_register_not_type_identity (DOC-56)."
        ),
    )
    args = safe_parse_args(parser)

    if not args.json:
        emit_error("--json is required for machine-readable output", ErrorCode.INVALID_ARGS)

    try:
        target_norm = _normalize_offset(args.field_offset)
    except ScriptError as exc:
        emit_error(str(exc), exc.code)

    base_reg = args.base_register.strip() if isinstance(args.base_register, str) else None
    if base_reg == "":
        base_reg = None

    params = {
        "algorithm_version": 4,
        "field_offset": target_norm,
    }
    if base_reg is not None:
        params["base_register"] = base_reg.lower()

    if not args.no_cache:
        cached = get_cached(args.db_path, "field_lifecycle_tracer", params=params)
        if cached is not None:
            emit_json(cached)
            return

    with db_error_handler(args.db_path, "tracing field lifecycle"):
        result = trace_field_lifecycle(
            args.db_path, args.field_offset, base_register=base_reg
        )

    if not args.no_cache:
        cache_result(args.db_path, "field_lifecycle_tracer", result, params=params)

    emit_json(result)


if __name__ == "__main__":
    main()
