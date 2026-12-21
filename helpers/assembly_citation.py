#!/usr/bin/env python3
"""Shared assembly citation presence matching.

INFRA-P3-001: one public predicate for \"instruction_text present in
assembly\". Semicolon-joined multi-instruction citations are matched
fragment-wise (all fragments required) after EA-prefix strip. Optional
hex-variant normalization supports ``0xFF`` vs ``0FFh`` equivalence.

Consumers (must call this module; do not reimplement):

- ``finding_schema.validate_assembly_citation``
- ``validate_scanner_run._verify_writer_instruction_in_assembly``
- ``validate_scanner_run._citation_verifies_in_assembly`` (normalize_hex=True;
  address fallback remains local to that caller)
- ``auxiliary_findings._instruction_in_assembly`` (thin wrapper)
"""

from __future__ import annotations

import re

from helpers.assembly_prefix import strip_ea_prefix, strip_ea_prefix_multiline


def normalize_hex_variants(text: str) -> str:
    """Normalize hex literals to a canonical delimited significant-digit form.

    Assembly listings and citations disagree on hex notation (``0xFF`` vs
    ``0FFh`` vs ``0ffh``). Each hex literal is rewritten to ``#<digits>#``
    (lowercase, leading zeros stripped, ``0`` maps to ``#0#``). The ``#``
    delimiters enforce token boundaries so a short value (``#ff#``) cannot
    coincidentally substring-match a longer one (``#ffffffff#``) after
    whitespace is stripped.

    Hex normalization MUST run on whitespace-intact text; callers strip
    whitespace after this function returns.
    """

    def _hx(m: re.Match) -> str:
        return "#" + (m.group(1).lower().lstrip("0") or "0") + "#"

    text = re.sub(r"0x([0-9A-Fa-f]+)", _hx, text)
    text = re.sub(r"\b([0-9A-Fa-f]+)h\b", _hx, text)
    return text


def instruction_fragments(
    instruction: str, *, normalize_hex: bool = False
) -> list[str]:
    """Split on ``;``, strip EA prefixes, drop empties; return compact forms.

    Trailing address annotations ``(0xSTART-0xEND)`` (range) or ``(0xADDR)``
    (single address) appended to an instruction (common subagent citation
    formats) are stripped before matching; the address is evidence, not
    part of the instruction text.
    """
    fragments: list[str] = []
    for part in instruction.split(";"):
        stripped = strip_ea_prefix(part.strip()).strip()
        # Strip trailing address annotation "(0x...-0x...)" or "(0x...)"
        # that subagents append to citations as evidence. The address is
        # not part of the instruction and would break the fragment match.
        stripped = re.sub(
            r"\s*\(0x[0-9A-Fa-f]+(?:-0x[0-9A-Fa-f]+)?\)\s*$", "", stripped
        )
        if not stripped:
            continue
        if normalize_hex:
            stripped = normalize_hex_variants(stripped)
        compact = "".join(stripped.split())
        if compact:
            fragments.append(compact)
    return fragments


def instruction_in_assembly(
    instruction: str,
    assembly: str,
    *,
    normalize_hex: bool = False,
) -> bool:
    """True iff every non-empty EA-stripped fragment is present in assembly.

    Semicolon-joined multi-instruction citations match when ALL fragments
    appear (independently) in the compact assembly text. Contiguous
    matching of the literal ``;`` character is intentionally not used.
    """
    if not instruction or not assembly:
        return False
    fragments = instruction_fragments(instruction, normalize_hex=normalize_hex)
    if not fragments:
        return False
    asm = strip_ea_prefix_multiline(assembly)
    if normalize_hex:
        asm = normalize_hex_variants(asm)
    asm_compact = "".join(asm.split())
    return all(frag in asm_compact for frag in fragments)
