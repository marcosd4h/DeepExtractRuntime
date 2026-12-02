#!/usr/bin/env python3
"""Generate IDL-like interface descriptions from reconstructed COM metadata.

Usage:
    python generate_idl.py <db_path>
    python generate_idl.py <db_path> --output interfaces.idl
    python generate_idl.py <db_path> --interface IAppInfoService
    python generate_idl.py <db_path> --json

Examples:
    python generate_idl.py extracted_dbs/appinfo_dll_e98d25a9e8.db
    python generate_idl.py extracted_dbs/appinfo_dll_e98d25a9e8.db --output reconstructed.idl
    python generate_idl.py extracted_dbs/appinfo_dll_e98d25a9e8.db --interface IAsyncOperation

Output:
    IDL-syntax interface blocks with method signatures, parameter types,
    HRESULT returns, and vtable slot comments.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Optional

from _common import (
    WORKSPACE_ROOT,
    IUNKNOWN_SLOTS,
    IINSPECTABLE_SLOTS,
    classify_vtable_as_com,
    decode_wrl_runtime_class,
    parse_com_class_from_mangled,
    parse_json_safe,
    parse_vtable_methods,
    resolve_db_path,
)

from helpers import open_individual_analysis_db
from helpers.errors import db_error_handler, safe_parse_args
from helpers.individual_analysis_db.records import parse_vtable_context_classes
from helpers.json_output import emit_json


def _classify_rtti_vtable_as_com(rtti_vt: dict[str, Any], class_name: str) -> dict[str, Any]:
    """Classify a v0.9.16 ``rtti_vtable`` entry as COM/WinRT when base_classes or name indicate COM."""
    bases = [b for b in (rtti_vt.get("base_classes") or []) if isinstance(b, str) and b]
    all_names = [class_name, *bases]
    if any(
        "IInspectable" in n or "IActivationFactory" in n
        or "Windows::Foundation" in n or "Windows::Internal" in n
        for n in all_names
    ):
        return {"is_com": True, "base_interface": "IInspectable", "custom_method_start_slot": 6}
    if any("IDispatch" in n for n in all_names):
        return {"is_com": True, "base_interface": "IDispatch", "custom_method_start_slot": 7}
    if any("IClassFactory" in n for n in all_names):
        return {"is_com": True, "base_interface": "IClassFactory", "custom_method_start_slot": 5}
    if any(
        "IUnknown" in n or "Microsoft::WRL" in n or "ATL::CCom" in n
        or bool(re.search(r"(?:^|::)I[A-Z]\w+", n))
        for n in all_names
    ):
        return {"is_com": True, "base_interface": "IUnknown", "custom_method_start_slot": 3}
    return {"is_com": False, "base_interface": None, "custom_method_start_slot": 0}


def _synthesize_rtti_methods(slot_count: int, base_interface: str) -> list[dict[str, Any]]:
    """Synthesize vtable slot descriptors when RTTI vtable has unmangled ``sub_*`` slots."""
    base_map = IINSPECTABLE_SLOTS if base_interface == "IInspectable" else IUNKNOWN_SLOTS
    methods: list[dict[str, Any]] = []
    for slot in range(max(slot_count, 0)):
        m_name = base_map.get(slot, f"MethodSlot{slot}")
        methods.append({
            "slot": slot,
            "offset_hex": f"0x{slot * 8:02X}",
            "method_name": m_name,
            "raw_signature": f"{m_name}()",
        })
    return methods


def generate_idl(db_path: str, interface_filter: str = "") -> dict:
    """Generate IDL-like descriptions from COM metadata in a module.

    Returns dict with IDL text, parsed interface list, and summary.
    """
    with db_error_handler(db_path, "generating IDL"):
        with open_individual_analysis_db(db_path) as db:
            file_info = db.get_file_info()
            module_name = file_info.file_name if file_info else "(unknown)"
            all_functions = db.get_all_functions()

    # Collect all vtable skeletons and rtti_vtable interfaces (deduplicated)
    seen_skeletons: set[str] = set()
    seen_rtti_keys: set[tuple[str, str, int]] = set()
    interfaces: list[dict[str, Any]] = []

    for func in all_functions:
        vtable_ctx = parse_json_safe(func.vtable_contexts)
        if not vtable_ctx or not isinstance(vtable_ctx, list):
            continue

        for entry in vtable_ctx:
            if not isinstance(entry, dict):
                continue
            classes = entry.get("reconstructed_classes", [])
            source_ea = entry.get("source_ea", "")
            rtti_vt = entry.get("rtti_vtable") if isinstance(entry.get("rtti_vtable"), dict) else None
            rtti_cls_names = (
                parse_vtable_context_classes([{"rtti_vtable": rtti_vt}])
                if rtti_vt is not None else []
            )
            emitted_rtti_for_entry = False

            for skeleton in classes:
                if not isinstance(skeleton, str) or skeleton in seen_skeletons:
                    continue
                skel_classes = parse_vtable_context_classes([{"reconstructed_classes": [skeleton]}])
                if not skel_classes:
                    continue
                seen_skeletons.add(skeleton)

                raw_methods = parse_vtable_methods(skeleton)
                methods = [
                    {**m, "slot": idx, "offset_hex": f"0x{idx * 8:02X}"}
                    for idx, m in enumerate(
                        m for m in raw_methods
                        if "`RTTI Complete Object Locator'" not in m.get("raw_signature", "")
                    )
                ]
                if not methods:
                    continue

                class_name = skel_classes[0]
                com_info = classify_vtable_as_com(methods, class_name=class_name)
                if not com_info["is_com"] and rtti_vt is not None and class_name in rtti_cls_names:
                    com_info = _classify_rtti_vtable_as_com(rtti_vt, class_name)
                if not com_info["is_com"]:
                    continue

                if interface_filter and interface_filter.lower() not in class_name.lower():
                    continue

                iface_entry: dict[str, Any] = {
                    "class_name": class_name,
                    "base_interface": com_info["base_interface"],
                    "custom_start_slot": com_info["custom_method_start_slot"],
                    "methods": methods,
                    "source_ea": source_ea,
                    "source_function_id": func.function_id,
                }
                if rtti_vt is not None and class_name in rtti_cls_names:
                    emitted_rtti_for_entry = True
                    iface_entry["rtti_vtable"] = {
                        "class_name": class_name,
                        "base_classes": list(rtti_vt.get("base_classes") or []),
                        "subobject_offset": rtti_vt.get("subobject_offset", 0),
                        "slot_count": rtti_vt.get("slot_count", len(methods)),
                        "source": rtti_vt.get("source", ""),
                    }
                interfaces.append(iface_entry)

            # Fallback: consume v0.9.16 rtti_vtable even when reconstructed_classes is empty (sub_*)
            if rtti_vt is not None and rtti_cls_names and not emitted_rtti_for_entry:
                rtti_cls = rtti_cls_names[0]
                rtti_key = (
                    str(rtti_vt.get("address") or source_ea),
                    rtti_cls,
                    int(rtti_vt.get("subobject_offset") or 0),
                )
                if rtti_key in seen_rtti_keys:
                    continue
                com_info = _classify_rtti_vtable_as_com(rtti_vt, rtti_cls)
                if not com_info["is_com"]:
                    continue
                if interface_filter and interface_filter.lower() not in rtti_cls.lower():
                    continue
                seen_rtti_keys.add(rtti_key)
                slot_count = int(rtti_vt.get("slot_count") or 0)
                methods = _synthesize_rtti_methods(slot_count, com_info["base_interface"])
                interfaces.append({
                    "class_name": rtti_cls,
                    "base_interface": com_info["base_interface"],
                    "custom_start_slot": com_info["custom_method_start_slot"],
                    "methods": methods,
                    "source_ea": rtti_vt.get("address") or source_ea,
                    "source_function_id": func.function_id,
                    "rtti_vtable": {
                        "class_name": rtti_cls,
                        "base_classes": list(rtti_vt.get("base_classes") or []),
                        "subobject_offset": rtti_vt.get("subobject_offset", 0),
                        "slot_count": slot_count,
                        "source": rtti_vt.get("source", ""),
                    },
                })

    # Also collect method signatures from function DB for richer IDL
    class_method_sigs: dict[str, list[dict]] = defaultdict(list)
    for func in all_functions:
        mangled = func.mangled_name or ""
        parsed = parse_com_class_from_mangled(mangled)
        if not parsed:
            continue
        cls = parsed["class_name"]
        ns = parsed.get("namespaces") or []
        full_cls = "::".join([*ns, cls]) if ns else cls
        if parsed["role"] == "method" and parsed["method_name"]:
            sig_entry = {
                "method_name": parsed["method_name"],
                "function_id": func.function_id,
                "signature": func.function_signature or "",
                "signature_extended": func.function_signature_extended or "",
            }
            class_method_sigs[cls].append(sig_entry)
            if full_cls != cls:
                class_method_sigs[full_cls].append(sig_entry)

    # Generate IDL text
    idl_lines = _build_idl_text(module_name, interfaces, class_method_sigs)

    return {
        "module": module_name,
        "interface_count": len(interfaces),
        "interfaces": interfaces,
        "idl_text": "\n".join(idl_lines),
    }


def _build_idl_text(
    module_name: str,
    interfaces: list[dict],
    class_method_sigs: dict[str, list[dict]],
) -> list[str]:
    """Build IDL-like text from parsed interface data."""
    lines = [
        f"// Reconstructed COM Interfaces from: {module_name}",
        f"// Auto-generated by com-interface-reconstruction skill",
        f"// Slot offsets are x64 (8 bytes per slot)",
        "",
        'import "unknwn.idl";',
        "",
    ]

    for iface in interfaces:
        class_name = iface["class_name"]
        base = iface["base_interface"]
        custom_start = iface["custom_start_slot"]
        methods = iface["methods"]

        # Try to infer an interface name from the class name
        iface_name = _infer_interface_name(class_name)

        lines.append(f"// Source: vtable at {iface['source_ea']} (function #{iface['source_function_id']})")
        lines.append(f"// Class: {class_name}")
        lines.append(f"[uuid(unknown)]")
        lines.append(f"interface {iface_name} : {base}")
        lines.append("{")

        # Emit custom methods (skip base interface slots)
        custom_methods = [m for m in methods if m["slot"] >= custom_start]

        # Try to enrich with signatures from the function DB
        sig_lookup: dict[str, dict] = {}
        for sig_info in class_method_sigs.get(class_name, []):
            sig_lookup[sig_info["method_name"]] = sig_info

        for m in custom_methods:
            slot = m["slot"]
            offset = m["offset_hex"]
            method_name = m["method_name"]

            # Try to get a real signature
            sig_info = sig_lookup.get(method_name)
            if sig_info and sig_info["signature_extended"]:
                params = _extract_params_from_sig(sig_info["signature_extended"])
                ret_type = _extract_return_type(sig_info["signature_extended"])
                param_str = ", ".join(params) if params else ""
                lines.append(f"    // Slot {slot} ({offset})")
                lines.append(f"    {ret_type} {method_name}({param_str});")
            elif sig_info and sig_info["signature"]:
                params = _extract_params_from_sig(sig_info["signature"])
                ret_type = _extract_return_type(sig_info["signature"])
                param_str = ", ".join(params) if params else ""
                lines.append(f"    // Slot {slot} ({offset})")
                lines.append(f"    {ret_type} {method_name}({param_str});")
            else:
                lines.append(f"    // Slot {slot} ({offset})")
                lines.append(f"    HRESULT {method_name}(/* params unknown */);")

        lines.append("};")
        lines.append("")

    if not interfaces:
        lines.append("// No COM vtable interfaces detected in this module.")
        lines.append("")

    return lines


def _infer_interface_name(class_name: str) -> str:
    """Infer an interface name from a class name.

    Heuristics:
    - If class starts with 'C', generate 'I' prefix: CMyClass -> IMyClass
    - If class already starts with 'I', keep it
    - Otherwise prefix with 'I'
    """
    name = class_name.split("::")[-1]  # Use innermost name
    if name.startswith("C") and len(name) > 1 and name[1].isupper():
        return "I" + name[1:]
    if name.startswith("I") and len(name) > 1 and name[1].isupper():
        return name
    return "I" + name


def _extract_params_from_sig(signature: str) -> list[str]:
    """Extract parameter list from a function signature string."""
    # Find the parameter part between parentheses
    paren_match = re.search(r'\((.+)\)', signature)
    if not paren_match:
        return []

    params_str = paren_match.group(1).strip()
    if not params_str or params_str in ("void", ""):
        return []

    # Split by comma respecting template brackets
    depth = 0
    current = []
    params = []
    for ch in params_str:
        if ch in ('<', '('):
            depth += 1
            current.append(ch)
        elif ch in ('>', ')'):
            depth -= 1
            current.append(ch)
        elif ch == ',' and depth == 0:
            param = ''.join(current).strip()
            if param:
                params.append(_clean_param(param))
            current = []
        else:
            current.append(ch)
    remaining = ''.join(current).strip()
    if remaining:
        params.append(_clean_param(remaining))

    # Skip 'this' parameter (first param in __fastcall member functions)
    if params and ("this" in params[0].lower() or params[0].endswith("*") and "::" in signature):
        # The first param might be the implicit 'this'
        # Check if the function signature is a member function
        pass  # Keep all params -- IDA signatures typically don't include 'this' explicitly

    return params


def _clean_param(param: str) -> str:
    """Clean up an IDA parameter string for IDL output."""
    # Remove __fastcall, __stdcall, etc.
    param = re.sub(r'__\w+call\s*', '', param)
    # Remove leading/trailing whitespace
    return param.strip()


def _extract_return_type(signature: str) -> str:
    """Extract the return type from a function signature."""
    # Pattern: "return_type __calling_conv name(..."
    paren_idx = signature.find('(')
    if paren_idx < 0:
        return "HRESULT"
    prefix = signature[:paren_idx].strip()

    # Remove calling convention
    prefix = re.sub(r'__\w+call\s*', '', prefix)
    # Remove function name (last word)
    parts = prefix.rsplit(None, 1)
    if len(parts) >= 2:
        ret = parts[0].strip()
        # Map common IDA types to COM types
        if ret in ("__int64", "long long", "LONGLONG"):
            return "HRESULT"
        if ret == "__int32" or ret == "long":
            return "HRESULT"
        return ret
    return "HRESULT"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate IDL-like interface descriptions from COM metadata.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("db_path", help="Path to the individual analysis DB")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("--output", dest="output_file",
                        help="Write IDL text to file instead of stdout")
    parser.add_argument("--interface", dest="interface_filter", default="",
                        help="Filter to interfaces matching this name pattern")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    with db_error_handler(db_path, "IDL generation"):
        data = generate_idl(db_path, interface_filter=args.interface_filter)

    if args.json:
        emit_json(data)
    elif args.output_file:
        out_path = Path(args.output_file)
        out_path.write_text(data["idl_text"], encoding="utf-8")
        print(f"IDL written to {out_path} ({data['interface_count']} interfaces)")
    else:
        print(data["idl_text"])


if __name__ == "__main__":
    main()
