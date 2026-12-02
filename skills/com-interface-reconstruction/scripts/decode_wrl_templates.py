#!/usr/bin/env python3
"""Decode Microsoft::WRL::* template instantiations from mangled/demangled names.

Usage:
    python decode_wrl_templates.py <db_path>
    python decode_wrl_templates.py <db_path> --json
    python decode_wrl_templates.py <db_path> --type RuntimeClass
    python decode_wrl_templates.py <db_path> --type ComPtr

Examples:
    python decode_wrl_templates.py extracted_dbs/appinfo_dll_e98d25a9e8.db
    python decode_wrl_templates.py extracted_dbs/appinfo_dll_e98d25a9e8.db --json
    python decode_wrl_templates.py extracted_dbs/appinfo_dll_e98d25a9e8.db --type RuntimeClass

Output:
    Decoded WRL class hierarchies: interface lists per RuntimeClass, flags,
    ComPtr usage, weak reference support, FtmBase presence.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

from _common import (
    WORKSPACE_ROOT,
    RUNTIME_CLASS_FLAGS,
    WRLClassInfo,
    _label_from_interfaces,
    decode_comptr_usage,
    decode_wrl_runtime_class,
    parse_com_class_from_mangled,
    parse_json_safe,
    resolve_db_path,
)

from helpers import load_function_index_for_db, open_individual_analysis_db
from helpers.errors import db_error_handler, safe_parse_args
from helpers.function_index.index import get_library_tag, is_library_function
from helpers.individual_analysis_db.records import (
    is_vtable_slot_function,
    parse_vtable_context_classes,
)
from helpers.json_output import emit_json

_RUNTIME_CLASS_OPEN_RE = re.compile(
    r"(?:Microsoft::WRL::(?:Details::)?|(?<![:\w]))(RuntimeClassImpl|RuntimeClass)<"
)
_ACTIVATION_FACTORY_OPEN_RE = re.compile(
    r"(?:Microsoft::WRL::(?:Details::)?|Details::|(?<![:\w]))(AgileActivationFactory|ActivationFactory)<"
)
_CREATE_FACTORY_OPEN_RE = re.compile(
    r"(?:Microsoft::WRL::Details::|Details::|(?<![:\w]))(CreateActivationFactory)<"
)
_COMPTR_OPEN_RE = re.compile(
    r"(?:Microsoft::WRL::|(?<![:\w]))(ComPtr)<"
)
_IMPLEMENTS_HELPER_OPEN_RE = re.compile(
    r"(?:Microsoft::WRL::Details::|Details::|(?<![:\w]))(ImplementsHelper)<"
)
_IMPLEMENTS_WRAPPER_OPEN_RE = re.compile(
    r"^(?:Microsoft::WRL::(?:Details::)?|Details::)?(Implements|CloakedIid)<"
)


def _extract_balanced_templates(text: str, open_re: re.Pattern[str]) -> list[tuple[str, str, str]]:
    """Return ``(kind, inner_args, full_template_expr)`` for balanced ``<...>`` matches."""
    if not text or "<" not in text:
        return []
    matches: list[tuple[str, str, str]] = []
    for m in open_re.finditer(text):
        kind = m.group(1)
        start_full = m.start()
        open_idx = m.end() - 1  # index of '<'
        depth = 1
        i = open_idx + 1
        n = len(text)
        while i < n and depth > 0:
            ch = text[i]
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth -= 1
            i += 1
        if depth == 0:
            inner = text[open_idx + 1:i - 1]
            full_expr = text[start_full:i]
            matches.append((kind, inner, full_expr))
    return matches


def _split_balanced_args(text: str) -> list[str]:
    """Split top-level comma-separated template arguments respecting nested ``<...>``."""
    depth = 0
    cur: list[str] = []
    out: list[str] = []
    for ch in text:
        if ch == "<":
            depth += 1
            cur.append(ch)
        elif ch == ">":
            if depth > 0:
                depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            seg = "".join(cur).strip()
            if seg:
                out.append(seg)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _clean_elaborated_type(type_str: str) -> str:
    """Strip C++ elaborated type specifiers (``struct `` / ``class ``) and collapse spaces."""
    cleaned = re.sub(r"\b(?:struct|class)\s+", "", type_str).strip()
    cleaned = re.sub(r"\s*,\s*", ", ", cleaned)
    cleaned = re.sub(r"\s+>", ">", cleaned)
    return cleaned


def _unwrap_wrl_interface_args(args: list[str]) -> tuple[list[str], bool]:
    """Flatten WRL interface args, unwrapping ``Implements<...>`` / ``CloakedIid<...>``."""
    interfaces: list[str] = []
    has_ftm = False
    for raw_arg in args:
        arg = _clean_elaborated_type(raw_arg)
        if not arg:
            continue
        if arg == "Nil" or arg.endswith("::Nil"):
            continue
        if "RuntimeClassFlags<" in arg or re.fullmatch(r"\d+", arg):
            continue
        if "FtmBase" in arg and "<" not in arg:
            has_ftm = True
            continue
        wrap = _extract_balanced_templates(arg, _IMPLEMENTS_WRAPPER_OPEN_RE)
        if wrap:
            sub_ifaces, sub_ftm = _unwrap_wrl_interface_args(_split_balanced_args(wrap[0][1]))
            if sub_ftm:
                has_ftm = True
            for si in sub_ifaces:
                if si not in interfaces:
                    interfaces.append(si)
            continue
        if "FtmBase" in arg:
            has_ftm = True
            continue
        if arg not in interfaces:
            interfaces.append(arg)
    return interfaces, has_ftm


def _infer_concrete_class_from_context(texts: list[str]) -> str | None:
    """Infer concrete C++ class name from function/signature/CreatorMap strings."""
    for txt in texts:
        if not txt:
            continue
        cf = _extract_balanced_templates(txt, _CREATE_FACTORY_OPEN_RE)
        if cf:
            cand = _clean_elaborated_type(cf[0][1]).split(",")[0].strip()
            if cand and not cand.startswith("Microsoft::WRL"):
                return cand.split("::")[-1]
        make_match = re.search(r"Make(?:AndInitialize)?<([^,<>]+)", txt)
        if make_match:
            cand = _clean_elaborated_type(make_match.group(1))
            if cand and not cand.startswith("Microsoft::WRL"):
                return cand.split("::")[-1]

    for txt in texts:
        if not txt or "::" not in txt or txt.startswith("`"):
            continue
        head = txt.split("(", 1)[0].strip()
        # Strip return type / calling convention if signature
        tokens = head.split()
        sym = tokens[-1].lstrip("*&") if tokens else head
        if "::" not in sym:
            continue
        owner = sym.rsplit("::", 1)[0]
        if any(owner.startswith(p) for p in ("Microsoft::WRL", "wil::", "wistd::", "std::", "ATL::")):
            continue
        if "<" not in owner and owner not in ("Unknown", ""):
            return owner.split("::")[-1]
    return None


def _decode_wrl_templates_from_text(
    text: str,
    context_texts: list[str],
    mangled_name: str = "",
) -> list[tuple[str, WRLClassInfo]]:
    """Decode ``RuntimeClass*`` and ``*ActivationFactory`` templates from *text*.

    Returns list of ``(template_kind, WRLClassInfo)`` where ``template_kind``
    is ``"RuntimeClass"`` or ``"ActivationFactory"``.
    """
    decoded: list[tuple[str, WRLClassInfo]] = []
    concrete_hint = _infer_concrete_class_from_context([text, *context_texts])

    # 1. Balanced RuntimeClassImpl<...> / RuntimeClass<...>
    for kind, inner, full_expr in _extract_balanced_templates(text, _RUNTIME_CLASS_OPEN_RE):
        args = _split_balanced_args(inner)
        if not args:
            continue
        flags_match = re.search(r"RuntimeClassFlags<(\d+)>", args[0])
        if not flags_match:
            info = decode_wrl_runtime_class(text, mangled_name)
            if info:
                if info.class_name == "Unknown" and concrete_hint:
                    info.class_name = concrete_hint
                decoded.append(("RuntimeClass", info))
            continue

        flags_val = int(flags_match.group(1))
        if kind == "RuntimeClassImpl" and len(args) >= 5 and all(re.fullmatch(r"\d+", a.strip()) for a in args[1:4]):
            weak_ref = args[1].strip() == "1"
            iinspectable = args[2].strip() == "1"
            iface_args = args[4:]
        else:
            weak_ref = False
            iinspectable = flags_val in (1, 3)
            iface_args = args[1:]

        interfaces, has_ftm = _unwrap_wrl_interface_args(iface_args)
        cls_name = concrete_hint or "Unknown"
        decoded.append((
            "RuntimeClass",
            WRLClassInfo(
                class_name=cls_name,
                full_name=full_expr,
                runtime_class_flags=flags_val,
                flags_meaning=RUNTIME_CLASS_FLAGS.get(flags_val, f"Unknown({flags_val})"),
                weak_reference_support=weak_ref,
                iinspectable_support=iinspectable,
                interfaces=interfaces,
                has_ftm_base=has_ftm,
            ),
        ))

    # 2. Balanced ActivationFactory<...> / AgileActivationFactory<...> / Details::ActivationFactory<...>
    for kind, inner, full_expr in _extract_balanced_templates(text, _ACTIVATION_FACTORY_OPEN_RE):
        args = _split_balanced_args(inner)
        interfaces, has_ftm = _unwrap_wrl_interface_args(args)
        if kind == "AgileActivationFactory":
            has_ftm = True
        if "IActivationFactory" not in interfaces:
            interfaces.append("IActivationFactory")
        cls_name = concrete_hint or "Unknown"
        decoded.append((
            "ActivationFactory",
            WRLClassInfo(
                class_name=cls_name,
                full_name=full_expr,
                runtime_class_flags=1,
                flags_meaning=RUNTIME_CLASS_FLAGS.get(1, "WinRt"),
                weak_reference_support=False,
                iinspectable_support=True,
                interfaces=interfaces,
                has_ftm_base=has_ftm,
            ),
        ))

    return decoded


def decode_wrl_module(db_path: str, type_filter: str = "", *, app_only: bool = False) -> dict:
    """Decode all WRL template instantiations in a module.

    Args:
        db_path: Path to the individual analysis DB.
        type_filter: Optional filter -- "RuntimeClass", "ActivationFactory", "ComPtr", "HString".
        app_only: Exclude non-WRL library boilerplate functions when True.

    Returns dict with WRL classes, ComPtr usage, and summary.
    """
    with db_error_handler(db_path, "decoding WRL templates"):
        with open_individual_analysis_db(db_path) as db:
            file_info = db.get_file_info()
            module_name = file_info.file_name if file_info else "(unknown)"
            all_functions = db.get_all_functions()
            guard_eas = db.get_cfg_guard_target_eas()

    function_index = load_function_index_for_db(db_path)

    # Pre-scan CreateActivationFactory<ConcreteClass> across module for concrete factory naming
    factory_concrete_names: list[str] = []
    for func in all_functions:
        for candidate_txt in (func.function_name or "", func.function_signature_extended or ""):
            for _, inner, _ in _extract_balanced_templates(candidate_txt, _CREATE_FACTORY_OPEN_RE):
                cname = _clean_elaborated_type(inner).split(",")[0].strip()
                if cname and not cname.startswith("Microsoft::WRL"):
                    short_c = cname.split("::")[-1]
                    if short_c not in factory_concrete_names:
                        factory_concrete_names.append(short_c)

    wrl_classes: dict[str, WRLClassInfo] = {}
    wrl_class_kinds: dict[str, str] = {}
    comptr_usage: dict[str, list[dict]] = defaultdict(list)
    comptr_seen: set[tuple[str, int]] = set()
    hstring_refs: list[dict] = []
    implements_helpers: list[dict] = []
    wrl_function_ids: set[int] = set()

    tf_lower = type_filter.lower().strip()

    for func in all_functions:
        fname = func.function_name or ""
        mangled = func.mangled_name or ""
        sig_demangled = func.function_signature or ""
        sig_ext = func.function_signature_extended or ""
        fid = func.function_id

        idx_entry = None
        if function_index is not None:
            idx_entry = function_index.get(fname) or function_index.get(mangled)
        lib_tag = get_library_tag(idx_entry) if idx_entry is not None else None
        is_non_wrl_lib = bool(idx_entry is not None and is_library_function(idx_entry) and lib_tag != "WRL")

        if app_only and idx_entry is not None and is_library_function(idx_entry):
            continue

        # Only attribute vtable_contexts WRL base templates to true virtual-slot
        # functions whose own demangled symbol is not already a Microsoft::WRL::*
        # helper/module class (preventing .rdata neighbor bleed across vtables,
        # CFG/XFG guard targets, FUNC_THUNK import stubs, and static/free functions).
        can_use_vtc = (
            not is_non_wrl_lib
            and is_vtable_slot_function(func, guard_target_eas=guard_eas)
            and not fname.startswith("Microsoft::WRL::")
        )
        vtc_classes = parse_vtable_context_classes(func.vtable_contexts) if can_use_vtc else []

        is_wrl_func = (
            lib_tag == "WRL"
            or "Microsoft::WRL" in fname
            or "Microsoft::WRL" in mangled
            or "Microsoft::WRL" in sig_demangled
            or "Microsoft::WRL" in sig_ext
            or any("Microsoft::WRL" in vc for vc in vtc_classes)
        )
        if is_wrl_func:
            wrl_function_ids.add(fid)

        func_info = {"function_id": fid, "function_name": fname}
        context_texts = [fname, sig_demangled, sig_ext, *vtc_classes]

        # --- RuntimeClassImpl / RuntimeClass / ActivationFactory / AgileActivationFactory ---
        if not tf_lower or tf_lower in ("runtimeclass", "activationfactory"):
            seen_keys_for_func: set[str] = set()
            for candidate_txt in context_texts:
                if not candidate_txt:
                    continue
                for kind, info in _decode_wrl_templates_from_text(candidate_txt, context_texts, mangled):
                    if tf_lower == "runtimeclass" and kind != "RuntimeClass":
                        continue
                    if tf_lower == "activationfactory" and kind != "ActivationFactory":
                        continue
                    if (
                        kind == "ActivationFactory"
                        and info.class_name == "Unknown"
                        and len(factory_concrete_names) == 1
                    ):
                        info.class_name = factory_concrete_names[0]
                    _finalize_class_name(info)
                    key = _make_class_key(info)
                    if key in seen_keys_for_func:
                        continue
                    seen_keys_for_func.add(key)
                    wrl_function_ids.add(fid)
                    if key in wrl_classes:
                        if not any(sf["function_id"] == fid for sf in wrl_classes[key].source_functions):
                            wrl_classes[key].source_functions.append(func_info)
                        if (
                            info.class_name != "Unknown"
                            and (
                                wrl_classes[key].class_name == "Unknown"
                                or wrl_classes[key].class_name.startswith("I")
                                and not info.class_name.startswith("I")
                            )
                        ):
                            wrl_classes[key].class_name = info.class_name
                    else:
                        info.source_functions = [func_info]
                        wrl_classes[key] = info
                        wrl_class_kinds[key] = kind

        # --- ComPtr usage (across function_name, function_signature, and function_signature_extended) ---
        if not tf_lower or tf_lower == "comptr":
            for candidate_txt in (fname, sig_demangled, sig_ext):
                if "ComPtr<" not in candidate_txt:
                    continue
                for _, inner, _ in _extract_balanced_templates(candidate_txt, _COMPTR_OPEN_RE):
                    iface = _clean_elaborated_type(inner)
                    if iface and (iface, fid) not in comptr_seen:
                        comptr_seen.add((iface, fid))
                        comptr_usage[iface].append(func_info)

        # --- HStringReference ---
        if is_wrl_func and (not tf_lower or tf_lower == "hstring"):
            if "HStringReference" in fname or "HString" in fname:
                hstring_refs.append(func_info)

        # --- ImplementsHelper (interface enumeration) ---
        if is_wrl_func and not tf_lower and "ImplementsHelper<" in fname:
            implements_helpers.append({
                **func_info,
                "interfaces": _extract_implements_interfaces(fname),
            })

    summary = {
        "total_wrl_functions": len(wrl_function_ids),
        "wrl_runtime_classes": len(wrl_classes),
        "wrl_activation_factories": sum(1 for k in wrl_class_kinds.values() if k == "ActivationFactory"),
        "comptr_interfaces": len(comptr_usage),
        "hstring_references": len(hstring_refs),
        "implements_helpers": len(implements_helpers),
    }

    return {
        "module": module_name,
        "wrl_summary": summary,
        "wrl_classes": [info.to_dict() for info in sorted(wrl_classes.values(), key=lambda x: x.class_name)],
        "comptr_usage": {
            iface: funcs for iface, funcs in sorted(comptr_usage.items())
        },
        "hstring_references": hstring_refs,
        "implements_helpers": implements_helpers,
    }


def _make_class_key(info: WRLClassInfo) -> str:
    """Create a dedup key for a WRL class based on its interface list and flags."""
    ifaces = tuple(sorted(info.interfaces))
    return f"{info.runtime_class_flags}|{ifaces}"


def _finalize_class_name(info: WRLClassInfo) -> None:
    """Set a meaningful class name if extraction returned 'Unknown'."""
    if info.class_name == "Unknown" and info.interfaces:
        info.class_name = _label_from_interfaces(info.interfaces)


def _extract_implements_interfaces(fname: str) -> list[str]:
    """Extract interface names from an ImplementsHelper function name."""
    matches = _extract_balanced_templates(fname, _IMPLEMENTS_HELPER_OPEN_RE)
    if not matches:
        return []
    args = _split_balanced_args(matches[0][1])
    # ImplementsHelper<RuntimeClassFlags<N>, M, IFoo, IBar, ...>
    iface_args = args[2:] if len(args) >= 3 else args
    interfaces, _ = _unwrap_wrl_interface_args(iface_args)
    return interfaces


def print_text_decode(data: dict) -> None:
    """Print human-readable WRL template decode results."""
    s = data["wrl_summary"]
    print(f"{'=' * 80}")
    print(f"  WRL TEMPLATE DECODE: {data['module']}")
    print(f"{'=' * 80}")
    print()
    print(f"  Total WRL functions:      {s['total_wrl_functions']}")
    print(f"  WRL RuntimeClasses:       {s['wrl_runtime_classes']}")
    print(f"  ComPtr<> interfaces used: {s['comptr_interfaces']}")
    print(f"  HString references:       {s['hstring_references']}")
    print(f"  ImplementsHelper chains:  {s['implements_helpers']}")
    print()

    # WRL RuntimeClasses
    if data["wrl_classes"]:
        print(f"  WRL RUNTIME CLASSES:")
        print(f"  {'-' * 76}")
        for cls in data["wrl_classes"]:
            print(f"\n    Class: {cls['class_name']}")
            print(f"    Flags: RuntimeClassFlags<{cls['runtime_class_flags']}> = {cls['flags_meaning']}")
            print(f"    Weak ref:     {'Yes' if cls['weak_reference_support'] else 'No'}")
            print(f"    IInspectable: {'Yes' if cls['iinspectable_support'] else 'No'}")
            print(f"    FtmBase:      {'Yes' if cls['has_ftm_base'] else 'No'}")
            if cls["interfaces"]:
                print(f"    Interfaces:")
                for iface in cls["interfaces"]:
                    if len(iface) > 68:
                        iface = iface[:65] + "..."
                    print(f"      - {iface}")
            print(f"    Source functions: {len(cls['source_functions'])}")
            for sf in cls["source_functions"][:3]:
                name = sf["function_name"]
                if len(name) > 60:
                    name = name[:57] + "..."
                print(f"      [{sf['function_id']}] {name}")
            if len(cls["source_functions"]) > 3:
                print(f"      ... and {len(cls['source_functions']) - 3} more")
        print()

    # ComPtr usage
    if data["comptr_usage"]:
        print(f"  COMPTR INTERFACE USAGE:")
        print(f"  {'Interface':<50}  {'References':>10}")
        print(f"  {'-' * 50}  {'-' * 10}")
        for iface, funcs in sorted(data["comptr_usage"].items(), key=lambda x: -len(x[1])):
            display_iface = iface if len(iface) <= 50 else iface[:47] + "..."
            print(f"  {display_iface:<50}  {len(funcs):>10}")
        print()

    # ImplementsHelper chains
    if data["implements_helpers"]:
        print(f"  IMPLEMENTS HELPER CHAINS:")
        for ih in data["implements_helpers"]:
            name = ih["function_name"]
            if len(name) > 70:
                name = name[:67] + "..."
            print(f"    [{ih['function_id']}] {name}")
            if ih["interfaces"]:
                for iface in ih["interfaces"]:
                    if len(iface) > 60:
                        iface = iface[:57] + "..."
                    print(f"      -> {iface}")
        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Decode WRL template instantiations from a module.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("db_path", help="Path to the individual analysis DB")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("--type", dest="type_filter", default="",
                        help="Filter WRL type: RuntimeClass, ActivationFactory, ComPtr, HString")
    parser.add_argument("--app-only", action="store_true",
                        help="Exclude non-application library boilerplate functions")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    with db_error_handler(db_path, "WRL template decoding"):
        data = decode_wrl_module(db_path, type_filter=args.type_filter, app_only=args.app_only)

    if args.json:
        emit_json(data)
    else:
        print_text_decode(data)


if __name__ == "__main__":
    main()
