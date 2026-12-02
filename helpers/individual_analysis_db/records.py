"""Dataclasses and shared schema helpers for individual analysis database rows."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from functools import cached_property
import json
import math
import re
from typing import Any, Generic, Optional, TypeVar


UINT64_MASK: int = 0xFFFFFFFFFFFFFFFF
INT64_SIGN_BIT: int = 1 << 63
UINT64_MOD: int = 1 << 64

# Authoritative IDA Pro func_t.flags bitmasks (ida_funcs.hpp)
IDA_FUNC_LIB: int = 0x04
IDA_FUNC_THUNK: int = 0x80


def to_unsigned_ea(value: Any) -> Optional[int]:
    """Convert a signed SQLite INT64 or hex/decimal EA string to unsigned 64-bit int.

    Returns ``None`` when *value* is ``None``, a boolean, empty, or unparseable.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value & UINT64_MASK
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            low = text.lower()
            if low.startswith(("0x", "-0x", "+0x")):
                parsed = int(text, 16)
            else:
                parsed = int(text, 10)
        except ValueError:
            return None
        return parsed & UINT64_MASK
    return None


def to_sqlite_int64(value: int) -> int:
    """Convert an unsigned 64-bit EA (or signed int64) to SQLite signed 64-bit INTEGER."""
    if isinstance(value, bool):
        raise TypeError("boolean is not a valid integer EA")
    u = int(value) & UINT64_MASK
    return u - UINT64_MOD if u >= INT64_SIGN_BIT else u


# Decompilation failure sentinel strings written by DeepExtractIDA/deep_extract/constants.py.
DECOMPILATION_FAILURE_EXACT: frozenset[str] = frozenset({
    "Decompiler not available",
    "Decompiler returned None",
    "Decompilation produced empty output",
    "Decompilation timed out",
    "Decompilation skipped (blacklisted)",
})
DECOMPILATION_FAILURE_PREFIX: str = "Decompilation failed:"

_SQL_WS_CHARS: str = "' ' || char(9) || char(10) || char(13)"

DECOMPILATION_FAILURE_SQL_FILTER: str = (
    "(decompiled_code IS NOT NULL "
    f"AND TRIM(decompiled_code, {_SQL_WS_CHARS}) != '' "
    "AND decompiled_code != 'Decompiler not available' "
    "AND decompiled_code != 'Decompiler returned None' "
    "AND decompiled_code != 'Decompilation produced empty output' "
    "AND decompiled_code != 'Decompilation timed out' "
    "AND decompiled_code != 'Decompilation skipped (blacklisted)' "
    "AND decompiled_code NOT LIKE 'Decompilation failed:%')"
)

# Explicit parenthesized two-valued SQL complement of DECOMPILATION_FAILURE_SQL_FILTER.
DECOMPILATION_FAILURE_SQL_MATCH: str = (
    "(decompiled_code IS NULL "
    f"OR TRIM(decompiled_code, {_SQL_WS_CHARS}) = '' "
    "OR decompiled_code = 'Decompiler not available' "
    "OR decompiled_code = 'Decompiler returned None' "
    "OR decompiled_code = 'Decompilation produced empty output' "
    "OR decompiled_code = 'Decompilation timed out' "
    "OR decompiled_code = 'Decompilation skipped (blacklisted)' "
    "OR decompiled_code LIKE 'Decompilation failed:%')"
)


def is_decompilation_failure(code: Optional[str]) -> bool:
    """Return True if *code* is None, blank, or a Hex-Rays failure sentinel."""
    if code is None or not isinstance(code, str):
        return True
    stripped = code.strip()
    if not stripped:
        return True
    return (
        stripped in DECOMPILATION_FAILURE_EXACT
        or code in DECOMPILATION_FAILURE_EXACT
        or stripped.startswith(DECOMPILATION_FAILURE_PREFIX)
        or code.startswith(DECOMPILATION_FAILURE_PREFIX)
    )


def has_real_decompiled(code: Optional[str]) -> bool:
    """Return True iff *code* is non-empty pseudocode and not a failure sentinel."""
    return not is_decompilation_failure(code)


def is_json_sentinel_dict(obj: Any) -> bool:
    """Return True if *obj* is a json_safety truncation or serialization-error sentinel."""
    if not isinstance(obj, dict) or not obj:
        return False
    if "_truncated" in obj or "_error" in obj:
        return True
    if "_serialization_metadata" in obj:
        other_keys = [k for k in obj.keys() if not str(k).startswith("_")]
        return len(other_keys) == 0
    return False


def parse_json_safe(raw: Optional[str]) -> Optional[Any]:
    """Safely parse a JSON string, returning *None* on failure.

    Handles ``None``, empty strings, the literal ``"null"``, and non-string
    inputs (already-parsed objects are returned as-is).
    """
    if raw is None:
        return None
    if not isinstance(raw, str):
        return raw
    text = raw.strip()
    if not text or text.lower() == "null":
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None


# Backward-compat alias used internally by record properties.
_parse_json = parse_json_safe


def is_analysis_warning(entry: Any) -> bool:
    """Return True if a diagnostic entry from ``analysis_errors`` is a warning."""
    if isinstance(entry, str):
        return "warning" in entry.lower()
    if not isinstance(entry, dict) or is_json_sentinel_dict(entry):
        return False
    severity = entry.get("severity")
    if isinstance(severity, str):
        sev_low = severity.strip().lower()
        if sev_low in ("warning", "warn", "info"):
            return True
        if sev_low in ("error", "critical", "fatal"):
            return False
    stage = entry.get("stage")
    if isinstance(stage, str):
        st = stage.strip().lower()
        if st == "hexrays_warning" or st.endswith("_warning") or st == "warning":
            return True
    if "warning_id" in entry and "error" not in entry:
        return True
    return False


def partition_analysis_diagnostics(
    raw_or_list: Any,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition an ``analysis_errors`` JSON payload into ``(errors, warnings)``."""
    data = parse_json_safe(raw_or_list) if isinstance(raw_or_list, str) else raw_or_list
    if data is None:
        return [], []

    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    if isinstance(data, list):
        for item in data:
            if is_json_sentinel_dict(item):
                continue
            if isinstance(item, dict):
                if is_analysis_warning(item):
                    warnings.append(item)
                else:
                    errors.append(item)
            elif isinstance(item, str) and item.strip():
                is_warn = is_analysis_warning(item)
                norm = {
                    "message": item,
                    "severity": "warning" if is_warn else "error",
                }
                (warnings if is_warn else errors).append(norm)
        return errors, warnings

    if isinstance(data, dict) and not is_json_sentinel_dict(data):
        if any(
            k in data
            for k in ("stage", "error", "reason", "message", "warning_id", "problem")
        ):
            (warnings if is_analysis_warning(data) else errors).append(data)
            return errors, warnings

        for key, val in data.items():
            if str(key).startswith("_"):
                continue
            is_warn_key = "warning" in str(key).lower()
            items = val if isinstance(val, list) else ([val] if val else [])
            for v in items:
                if isinstance(v, dict):
                    if is_json_sentinel_dict(v):
                        continue
                    is_warn = is_warn_key or is_analysis_warning(v)
                    (warnings if is_warn else errors).append(v)
                elif v is not None and str(v).strip():
                    msg = str(v)
                    is_warn = is_warn_key or ("warning" in msg.lower())
                    norm = {
                        "stage": str(key),
                        "message": msg,
                        "severity": "warning" if is_warn else "error",
                    }
                    (warnings if is_warn else errors).append(norm)

    return errors, warnings


# C/C++ keywords, primitives, storage/cv specifiers, and MSVC modifiers that
# must never be accepted as vtable class names.
_VTABLE_NOISE: frozenset[str] = frozenset({
    "void", "bool", "long", "unsigned", "char", "int", "short",
    "float", "double", "const", "class", "struct", "enum", "union",
    "signed", "wchar_t", "char8_t", "char16_t", "char32_t",
    "__int64", "__int32", "__int16", "__int8",
    "static", "virtual", "inline", "extern", "constexpr",
    "volatile", "mutable", "register", "auto", "nullptr_t",
    "final", "override",
    "__fastcall", "__stdcall", "__cdecl", "__thiscall",
    "__vectorcall", "__ptr64", "__ptr32", "__unaligned", "__w64",
})

# Closed 3-member set of legitimate MSVC C++ ABI vtable slot backtick tokens.
_MSVC_ABI_VTABLE_BACKTICK_SLOTS: tuple[str, ...] = (
    "`RTTI Complete Object Locator'",
    "`scalar deleting destructor'(",
    "`vector deleting destructor'(",
)

_MSVC_THUNK_SUFFIX_RE: re.Pattern[str] = re.compile(
    r"(?:::`(?:vtordisp|vtordispex|adjustor)\{[^'`]*\}')+\s*$"
)

_OPERATOR_ANGLE_RE: re.Pattern[str] = re.compile(
    r"\boperator\s*(?:<=>|<<=|>>=|->\*|->|<<|>>|<=|>=|<|>)(?!\s*<)"
)

_LEADING_CLASS_KW_RE: re.Pattern[str] = re.compile(r"^(?:class|struct)\b\s*")


def _clean_vtable_class_name(raw_name: Any) -> Optional[str]:
    """Normalize and validate an extracted C++ class name."""
    if not isinstance(raw_name, str):
        return None
    cn = _MSVC_THUNK_SUFFIX_RE.sub("", raw_name.strip()).strip()
    if not cn or cn in _VTABLE_NOISE:
        return None
    if cn.startswith("`") and "::" not in cn:
        return None
    if cn.endswith("'"):
        return None
    return cn


def _is_valid_virtual_member_line(line: str) -> bool:
    """Validate a ``virtual ...`` declaration line under ISO C++ & MSVC ABI."""
    if not line.startswith("virtual "):
        return False
    if any(tok in line for tok in _MSVC_ABI_VTABLE_BACKTICK_SLOTS):
        return True

    rest = line[len("virtual "):].strip()
    if not rest:
        return False

    depth = 0
    paren_idx = -1
    i = 0
    n = len(rest)
    while i < n:
        if rest[i] == "`":
            if rest.startswith("`anonymous namespace'", i):
                i += len("`anonymous namespace'")
                continue
            return False
        op_m = _OPERATOR_ANGLE_RE.match(rest, i)
        if op_m is not None:
            i = op_m.end()
            continue
        ch = rest[i]
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth < 0:
                return False
        elif ch == "(" and depth == 0:
            paren_idx = i
            break
        i += 1

    if paren_idx < 0 or depth != 0:
        return False
    if ")" not in rest[paren_idx + 1 :]:
        return False
    stem = rest[:paren_idx].rstrip()
    if not stem:
        return False
    # ISO C++ [temp.mem]/3: member function templates cannot be virtual.
    if stem.endswith(">") and not re.search(r"\boperator\b", stem):
        return False
    return True


def _extract_reconstructed_class_name(cls_text: str) -> Optional[str]:
    """Extract a validated C++ class name from a ``reconstructed_classes`` skeleton."""
    text = cls_text.strip()
    if not text:
        return None

    depth = 0
    in_bt = False
    brace_idx = -1
    colon_idx = -1
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if in_bt:
            if ch == "'":
                in_bt = False
            i += 1
            continue
        if ch == "`":
            in_bt = True
            i += 1
            continue
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth < 0:
                return None
        elif ch == ":" and depth == 0:
            if i + 1 < n and text[i + 1] == ":":
                i += 2
                continue
            if colon_idx < 0:
                colon_idx = i
        elif ch == "{" and depth == 0:
            brace_idx = i
            break
        i += 1

    if brace_idx < 0 or in_bt or depth != 0:
        return None

    close_brace_idx = text.rfind("}")
    if close_brace_idx <= brace_idx:
        return None
    body = text[brace_idx + 1 : close_brace_idx]
    virt_lines = [
        ln for ln in (raw.strip() for raw in body.splitlines())
        if ln.startswith("virtual ")
    ]
    if not virt_lines or not any(_is_valid_virtual_member_line(ln) for ln in virt_lines):
        return None

    header_end = colon_idx if colon_idx >= 0 else brace_idx
    hdr = text[:header_end].strip()
    stripped_any = False
    while True:
        m = _LEADING_CLASS_KW_RE.match(hdr)
        if not m:
            break
        stripped_any = True
        hdr = hdr[m.end():].strip()
    if not stripped_any or not hdr:
        return None

    hdr = re.sub(r"(?:\s+\bfinal\b)+\s*$", "", hdr).strip()
    if not hdr:
        return None

    j = len(hdr) - 1
    consumed_segment = False
    while j >= 0:
        if hdr[j] == ">":
            angle = 1
            j -= 1
            while j >= 0 and angle > 0:
                c = hdr[j]
                if c == "'":
                    bt_open = hdr.rfind("`", 0, j)
                    if bt_open >= 0 and "'" not in hdr[bt_open + 1 : j]:
                        j = bt_open - 1
                        continue
                if c == ">":
                    angle += 1
                elif c == "<":
                    angle -= 1
                j -= 1
            if angle != 0:
                return None
            while j >= 0 and hdr[j].isspace():
                j -= 1
            ident_end = j
            while j >= 0 and (hdr[j].isalnum() or hdr[j] in "_~$"):
                j -= 1
            if j == ident_end:
                return None
            consumed_segment = True
        elif hdr[j] == "'":
            bt_open = hdr.rfind("`", 0, j)
            if bt_open < 0 or "'" in hdr[bt_open + 1 : j]:
                return None
            j = bt_open - 1
            consumed_segment = True
        elif hdr[j].isalnum() or hdr[j] in "_~$":
            while j >= 0 and (hdr[j].isalnum() or hdr[j] in "_~$"):
                j -= 1
            consumed_segment = True
        else:
            break

        if j >= 1 and hdr[j - 1 : j + 1] == "::":
            j -= 2
            if j < 0:
                break
            continue
        break

    if not consumed_segment:
        return None

    prefix = hdr[: j + 1].strip()
    name = hdr[j + 1 :].strip()
    # ISO C++ [class.virtual]: static member functions cannot be virtual.
    if re.search(r"\bstatic\b", prefix):
        return None
    cleaned_prefix = prefix.replace("`anonymous namespace'", "")
    if "`" in cleaned_prefix or "'" in cleaned_prefix:
        return None
    return _clean_vtable_class_name(name)


def parse_vtable_context_classes(vtable_contexts: Any) -> list[str]:
    """Extract unique, validated C++ class names from ``vtable_contexts`` JSON or list."""
    if vtable_contexts is None:
        return []
    parsed = (
        parse_json_safe(vtable_contexts)
        if isinstance(vtable_contexts, str)
        else vtable_contexts
    )
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        return []

    result: list[str] = []
    seen: set[str] = set()
    for entry in parsed:
        if not isinstance(entry, dict) or is_json_sentinel_dict(entry):
            continue

        # Tier 1: authoritative MSVC RTTI vtable metadata or legacy class_name/class.
        tier1_found = False
        rtti = entry.get("rtti_vtable")
        candidates: list[Any] = []
        if isinstance(rtti, dict) and rtti.get("class_name"):
            candidates.append(rtti.get("class_name"))
        if entry.get("class_name"):
            candidates.append(entry.get("class_name"))
        elif entry.get("class"):
            candidates.append(entry.get("class"))
        for raw_cn in candidates:
            cn = _clean_vtable_class_name(raw_cn)
            if cn is not None:
                tier1_found = True
                if cn not in seen:
                    seen.add(cn)
                    result.append(cn)
        if tier1_found:
            continue

        # Tier 2: ISO C++ & MSVC ABI validation on reconstructed_classes skeletons.
        rc_list = entry.get("reconstructed_classes")
        if not isinstance(rc_list, list):
            continue
        for cls_text in rc_list:
            if not isinstance(cls_text, str):
                continue
            cn = _extract_reconstructed_class_name(cls_text)
            if cn is not None and cn not in seen:
                seen.add(cn)
                result.append(cn)

    return result


_DEMANGLED_MEMBER_SIG_RE: re.Pattern[str] = re.compile(
    r"^(?:\[thunk\]:\s*)?(?:public|protected|private):\s*(virtual\b)?"
)
_MSVC_VIRTUAL_ACCESS_RE: re.Pattern[str] = re.compile(
    r"@@(?:[UME]E?[A-D][A-Z]|[WOG](?:[0-9]|[^@]+@)E?[A-D][A-Z]|\$[0-5]|\$R[0-5])"
)
_MSVC_ADJUSTOR_THUNK_RE: re.Pattern[str] = re.compile(
    r"@@(?:[WOG](?:[0-9]|[^@]+@)E?[A-D][A-Z]|\$[0-5]|\$R[0-5])"
)
_UNMANGLED_SUB_RE: re.Pattern[str] = re.compile(r"^sub_[0-9A-Fa-f]+$")


def is_vtable_slot_function(
    func: "FunctionRecord",
    *,
    guard_target_eas: Collection[int] = (),
) -> bool:
    """Return True iff *func* can structurally occupy a C++ virtual method table slot.

    Eliminates ``.rdata`` neighbor-pointer bleed (PE LoadConfig CFG/XFG guard
    targets, IDA ``FUNC_THUNK`` import/PLT stubs, ``.CRT$XCU`` dynamic
    initializers, ``??$`` function templates per ISO C++ ``[temp.mem]/3``,
    ``@@Y`` free functions, ``@@S``/``static`` member functions, and
    ``@@Q``/``@@I``/``@@A`` non-virtual methods) using PE LoadConfig EAs,
    IDA ``function_flags``, IDA demangled signatures, and MSVC C++ ABI symbol
    encodings -- without any function-name prefix heuristics.
    """
    fname = (func.function_name or "").strip()
    mangled = (func.mangled_name or "").strip()
    sig = (func.function_signature or "").strip()
    sig_ext = (func.function_signature_extended or "").strip()
    if not fname and not mangled:
        return False

    start_ea = func.start_address
    if start_ea is not None and guard_target_eas and start_ea in guard_target_eas:
        return False

    if (
        "`dynamic initializer for '" in fname
        or "`dynamic atexit destructor for '" in fname
        or "`dynamic initializer for '" in sig
        or "`dynamic atexit destructor for '" in sig
    ):
        return False

    if sig_ext.startswith("static ") or sig.startswith("static "):
        return False

    flags = (
        func.function_flags
        if isinstance(func.function_flags, int) and not isinstance(func.function_flags, bool)
        else 0
    )
    if (flags & IDA_FUNC_THUNK) != 0:
        is_cpp_virtual_thunk = (
            bool(_MSVC_THUNK_SUFFIX_RE.search(fname))
            or sig.startswith("[thunk]:")
            or (mangled.startswith("?") and bool(_MSVC_ADJUSTOR_THUNK_RE.search(mangled)))
        )
        if not is_cpp_virtual_thunk:
            return False

    if mangled.startswith("?"):
        # Reject constructors (??0), function templates (??$ per ISO C++ [temp.mem]/3),
        # vftable/vbtable/vcall/static-guard/string/RTTI data symbols, and CRT init stubs.
        if mangled.startswith((
            "??0", "??$", "??_7", "??_8", "??_9", "??_B", "??_C", "??_R", "??__",
        )):
            return False
        m_sig = _DEMANGLED_MEMBER_SIG_RE.match(sig)
        if m_sig is not None:
            return m_sig.group(1) == "virtual"
        # IDA-demangled free functions have parameters but no class::scope qualifier.
        if "(" in sig and "::" not in sig.split("(", 1)[0]:
            return False
        return bool(_MSVC_VIRTUAL_ACCESS_RE.search(mangled))

    m_sig = _DEMANGLED_MEMBER_SIG_RE.match(sig)
    if m_sig is not None:
        return m_sig.group(1) == "virtual"
    if _UNMANGLED_SUB_RE.match(fname):
        return (flags & IDA_FUNC_LIB) == 0
    if "::" in fname:
        return (flags & IDA_FUNC_LIB) == 0
    return False


@dataclass(frozen=True)
class FileInfoRecord:
    file_path: str
    base_dir: Optional[str]
    file_name: Optional[str]
    file_extension: Optional[str]
    file_size_bytes: Optional[int]
    md5_hash: Optional[str]
    sha256_hash: Optional[str]
    imports: Optional[str]
    exports: Optional[str]
    entry_point: Optional[str]
    file_version: Optional[str]
    product_version: Optional[str]
    company_name: Optional[str]
    file_description: Optional[str]
    internal_name: Optional[str]
    original_filename: Optional[str]
    legal_copyright: Optional[str]
    product_name: Optional[str]
    time_date_stamp_str: Optional[str]
    file_modified_date_str: Optional[str]
    sections: Optional[str]
    pdb_path: Optional[str]
    rich_header: Optional[str]
    tls_callbacks: Optional[str]
    is_net_assembly: Optional[bool]
    clr_metadata: Optional[str]
    idb_cache_path: Optional[str]
    dll_characteristics: Optional[str]
    security_features: Optional[str]
    exception_info: Optional[str]
    load_config: Optional[str]
    analysis_timestamp: Optional[str]
    # v4 schema columns (absent on v1-v3 DBs; _row_to_file_info passes None
    # when the columns are missing).
    pe_image_base: Optional[int] = None
    ida_image_base: Optional[int] = None
    pe_header_blob: Optional[bytes] = None
    data_directories: Optional[str] = None
    tls_directory: Optional[str] = None

    @cached_property
    def parsed_imports(self) -> Optional[Any]:
        return _parse_json(self.imports)

    @cached_property
    def parsed_exports(self) -> Optional[Any]:
        return _parse_json(self.exports)

    @cached_property
    def parsed_entry_point(self) -> Optional[Any]:
        return _parse_json(self.entry_point)

    @cached_property
    def parsed_sections(self) -> Optional[Any]:
        return _parse_json(self.sections)

    @cached_property
    def parsed_rich_header(self) -> Optional[Any]:
        return _parse_json(self.rich_header)

    @cached_property
    def parsed_tls_callbacks(self) -> Optional[Any]:
        return _parse_json(self.tls_callbacks)

    @cached_property
    def parsed_clr_metadata(self) -> Optional[Any]:
        return _parse_json(self.clr_metadata)

    @cached_property
    def parsed_dll_characteristics(self) -> Optional[Any]:
        return _parse_json(self.dll_characteristics)

    @cached_property
    def parsed_security_features(self) -> Optional[Any]:
        return _parse_json(self.security_features)

    @cached_property
    def parsed_exception_info(self) -> Optional[Any]:
        return _parse_json(self.exception_info)

    @cached_property
    def parsed_load_config(self) -> Optional[Any]:
        return _parse_json(self.load_config)

    @cached_property
    def parsed_data_directories(self) -> Optional[Any]:
        return _parse_json(self.data_directories)

    @cached_property
    def parsed_tls_directory(self) -> Optional[Any]:
        return _parse_json(self.tls_directory)


@dataclass(frozen=True)
class FunctionRecord:
    function_id: int
    function_signature: Optional[str]
    function_signature_extended: Optional[str]
    mangled_name: Optional[str]
    function_name: Optional[str]
    assembly_code: Optional[str]
    decompiled_code: Optional[str]
    inbound_xrefs: Optional[str]
    outbound_xrefs: Optional[str]
    simple_inbound_xrefs: Optional[str]
    simple_outbound_xrefs: Optional[str]
    vtable_contexts: Optional[str]
    global_var_accesses: Optional[str]
    dangerous_api_calls: Optional[str]
    string_literals: Optional[str]
    stack_frame: Optional[str]
    loop_analysis: Optional[str]
    analysis_errors: Optional[str]
    created_at: Optional[str]
    # v3 schema columns (absent on v1 DBs; _row_to_function passes None
    # when the columns are missing). function_id is sequential on
    # v3-fresh DBs and is NOT a start address.
    function_address: Optional[int] = None
    function_end_address: Optional[int] = None
    function_size: Optional[int] = None
    function_flags: Optional[int] = None
    # True when the functions table has a function_address column.
    # Distinguishes v1 (column absent; function_id IS the EA) from
    # v3-migrated (column present but NULL; sequential id is not an EA).
    function_address_column_present: bool = False

    def to_identity_dict(self) -> dict[str, Any]:
        """JSON-safe identity fields only -- never code bodies or xref blobs.

        Used by CLI ``--json`` dumps of command validation. Including
        ``decompiled_code`` / ``assembly_code`` would make stdout huge and
        can crash ``json.dump`` mid-document if a raw record is nested.
        """
        return {
            "function_id": self.function_id,
            "function_name": self.function_name,
            "function_signature": self.function_signature,
            "function_signature_extended": self.function_signature_extended,
            "mangled_name": self.mangled_name,
            "function_address": self.function_address,
        }

    @cached_property
    def start_address(self) -> Optional[int]:
        """The function's start address across schema versions.

        - v3-fresh: ``function_address`` is the authoritative start EA.
        - v1: the ``function_address`` column is absent and
          ``function_id`` IS the start EA.
        - v3-migrated: the column exists but the value may be NULL.
          Sequential ``function_id`` must not be treated as an EA.
        """
        if self.function_address is not None:
            return to_unsigned_ea(self.function_address)
        if not self.function_address_column_present:
            return to_unsigned_ea(self.function_id)
        return None

    @cached_property
    def parsed_inbound_xrefs(self) -> Optional[Any]:
        return _parse_json(self.inbound_xrefs)

    @cached_property
    def parsed_outbound_xrefs(self) -> Optional[Any]:
        return _parse_json(self.outbound_xrefs)

    @cached_property
    def parsed_simple_inbound_xrefs(self) -> Optional[Any]:
        return _parse_json(self.simple_inbound_xrefs)

    @cached_property
    def parsed_simple_outbound_xrefs(self) -> Optional[Any]:
        return _parse_json(self.simple_outbound_xrefs)

    @cached_property
    def parsed_vtable_contexts(self) -> Optional[Any]:
        return _parse_json(self.vtable_contexts)

    @cached_property
    def parsed_global_var_accesses(self) -> Optional[Any]:
        return _parse_json(self.global_var_accesses)

    @cached_property
    def parsed_dangerous_api_calls(self) -> Optional[Any]:
        return _parse_json(self.dangerous_api_calls)

    @cached_property
    def parsed_string_literals(self) -> Optional[Any]:
        return _parse_json(self.string_literals)

    @cached_property
    def parsed_stack_frame(self) -> Optional[Any]:
        return _parse_json(self.stack_frame)

    @cached_property
    def parsed_loop_analysis(self) -> Optional[Any]:
        return _parse_json(self.loop_analysis)

    @cached_property
    def parsed_analysis_errors(self) -> Optional[Any]:
        return _parse_json(self.analysis_errors)


T = TypeVar("T")


@dataclass(frozen=True)
class Page(Generic[T]):
    """Paginated result set with metadata."""

    items: list[T]
    total: int
    page: int
    page_size: int

    @property
    def total_pages(self) -> int:
        if self.page_size <= 0:
            return 0
        return max(1, math.ceil(self.total / self.page_size))

    @property
    def has_next(self) -> bool:
        return self.page < self.total_pages

    @property
    def has_prev(self) -> bool:
        return self.page > 1


@dataclass(frozen=True)
class FunctionWithModuleInfo:
    """A function record combined with key module-level metadata."""

    function: FunctionRecord
    module_name: Optional[str]
    file_description: Optional[str]
    file_version: Optional[str]
    company_name: Optional[str]
