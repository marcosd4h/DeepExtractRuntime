"""Canonical extract-row builder for analysis-DB function payloads.

Skill CLIs and batch/lift helpers must call ``function_record_to_extract_dict``
instead of assembling ``decompiled_code`` / ``assembly_code`` / xref keys by
hand. ``EXTRACT_ROW_KEYS`` is the helper dict only — CLI ``--json`` may add
``status``, ``db_path``, and ``slice_applied``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Optional

from .errors import ErrorCode, ScriptError
from .individual_analysis_db import parse_json_safe

if TYPE_CHECKING:
    from .individual_analysis_db import FunctionRecord

EXTRACT_ROW_KEYS = (
    "function_id",
    "function_name",
    "function_signature",
    "function_signature_extended",
    "mangled_name",
    "decompiled_code",
    "assembly_code",
    "string_literals",
    "outbound_xrefs",
    "inbound_xrefs",
    "vtable_contexts",
    "global_var_accesses",
    "stack_frame",
    "loop_analysis",
    "function_address",
    "function_end_address",
    "function_size",
    "function_flags",
)


def parse_slice_spec(spec: str) -> tuple[int, int]:
    """Parse ``START:END`` (1-indexed, inclusive).

    ``START < 1`` and ``START > END`` are ``INVALID_ARGS``. ``END`` past the
    last line is allowed — callers clamp the body and keep the requested end
    in ``slice_applied``.
    """
    if ":" not in spec:
        raise ScriptError(
            "--slice must be START:END (1-indexed, inclusive)",
            ErrorCode.INVALID_ARGS,
        )
    start_s, end_s = spec.split(":", 1)
    try:
        start = int(start_s)
        end = int(end_s)
    except ValueError as exc:
        raise ScriptError(
            "--slice START and END must be integers",
            ErrorCode.INVALID_ARGS,
        ) from exc
    if start < 1:
        raise ScriptError(
            "--slice START must be >= 1",
            ErrorCode.INVALID_ARGS,
        )
    if start > end:
        raise ScriptError(
            "--slice START must be <= END",
            ErrorCode.INVALID_ARGS,
        )
    return start, end


def _strip_keys(obj: Any, keys: set[str]) -> Any:
    if isinstance(obj, dict):
        return {k: v for k, v in obj.items() if k not in keys}
    return obj


def _slice_text(text: str, start: int, end: int) -> str:
    lines = (text or "").split("\n")
    return "\n".join(lines[start - 1 : end])


def function_record_to_extract_dict(
    func: FunctionRecord,
    *,
    slice_range: tuple[int, int] | None = None,
    strip_has_canary: bool = True,
) -> dict[str, Any]:
    """Build the extract payload for *func*.

    Address fields are ``int`` on v3-fresh rows and ``None`` when the column
    is absent (v1) or NULL (v3-migrated). Never substitutes ``function_id``.
    """
    decompiled = func.decompiled_code or ""
    assembly = func.assembly_code or ""
    slice_meta: Optional[dict[str, int]] = None

    if slice_range is not None:
        start, end = slice_range
        dec_lines = decompiled.split("\n")
        asm_lines = assembly.split("\n")
        slice_meta = {
            "start": start,
            "end": end,
            "total_dec_lines": len(dec_lines),
            "total_asm_lines": len(asm_lines),
        }
        decompiled = _slice_text(decompiled, start, end)
        assembly = _slice_text(assembly, start, end)

    stack = parse_json_safe(func.stack_frame)
    if strip_has_canary:
        stack = _strip_keys(stack, {"has_canary"})

    result: dict[str, Any] = {
        "function_id": func.function_id,
        "function_name": func.function_name,
        "function_signature": func.function_signature,
        "function_signature_extended": func.function_signature_extended,
        "mangled_name": func.mangled_name,
        "decompiled_code": decompiled,
        "assembly_code": assembly,
        "string_literals": parse_json_safe(func.string_literals),
        "outbound_xrefs": parse_json_safe(func.simple_outbound_xrefs),
        "inbound_xrefs": parse_json_safe(func.simple_inbound_xrefs),
        "vtable_contexts": parse_json_safe(func.vtable_contexts),
        "global_var_accesses": parse_json_safe(func.global_var_accesses),
        "stack_frame": stack,
        "loop_analysis": parse_json_safe(func.loop_analysis),
        "function_address": func.function_address,
        "function_end_address": func.function_end_address,
        "function_size": func.function_size,
        "function_flags": func.function_flags,
    }
    if slice_meta is not None:
        result["slice_applied"] = slice_meta
    return result
