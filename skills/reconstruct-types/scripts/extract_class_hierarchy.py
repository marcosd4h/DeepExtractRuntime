#!/usr/bin/env python3
"""Extract class hierarchy from mangled names and vtable contexts.

Usage:
    python extract_class_hierarchy.py <db_path>
    python extract_class_hierarchy.py <db_path> --class <ClassName>
    python extract_class_hierarchy.py <db_path> --json

Examples:
    python extract_class_hierarchy.py extracted_dbs/appinfo_dll_e98d25a9e8.db
    python extract_class_hierarchy.py extracted_dbs/appinfo_dll_e98d25a9e8.db --class CSecurityDescriptor
    python extract_class_hierarchy.py extracted_dbs/appinfo_dll_e98d25a9e8.db --json

Output:
    Class hierarchy: constructors, destructors, virtual/non-virtual methods,
    vtable skeleton strings, and namespace structure.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))
from _common import WORKSPACE_ROOT, parse_class_from_mangled, parse_json_safe, resolve_db_path

from helpers import open_individual_analysis_db, load_function_index_for_db
from helpers.errors import db_error_handler, safe_parse_args
from helpers.function_index.index import is_library_function
from helpers.individual_analysis_db.records import (
    is_vtable_slot_function,
    parse_vtable_context_classes,
)
from helpers.json_output import emit_json

_BOILERPLATE_CLASS_PREFIXES = ("std::", "wil::", "wistd::", "Microsoft::WRL::")


def _split_qualified_class_name(full_name: str) -> tuple[list[str], str]:
    """Split a C++ qualified class name at top-level ``::`` (respecting ``<...>`` and backticks)."""
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_bt = False
    i = 0
    n = len(full_name)
    while i < n:
        ch = full_name[i]
        if in_bt:
            cur.append(ch)
            if ch == "'":
                in_bt = False
            i += 1
            continue
        if ch == "`":
            in_bt = True
            cur.append(ch)
            i += 1
            continue
        if ch == "<":
            depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch == ">" and depth > 0:
            depth -= 1
            cur.append(ch)
            i += 1
            continue
        if depth == 0 and full_name[i:i + 2] == "::":
            seg = "".join(cur).strip()
            if seg:
                parts.append(seg)
            cur = []
            i += 2
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    if not parts:
        return [], full_name
    return parts[:-1], parts[-1]


def _is_boilerplate_vtable_class(full_name: str) -> bool:
    return full_name == "type_info" or full_name.startswith(_BOILERPLATE_CLASS_PREFIXES)


def extract_hierarchy(db_path: str, class_filter: str | None = None, app_only: bool = False) -> dict:
    """Extract full class hierarchy from the database.

    Returns dict with 'module' and 'classes' keys.
    """
    with db_error_handler(db_path, "extracting class hierarchy"):
        with open_individual_analysis_db(db_path) as db:
            file_info = db.get_file_info()
            functions = db.get_all_functions()
            guard_eas = db.get_cfg_guard_target_eas()

    # Build library names set for --app-only filtering
    library_names: set[str] = set()
    if app_only:
        function_index = load_function_index_for_db(db_path)
        if function_index:
            library_names = {k for k, v in function_index.items() if is_library_function(v)}

    classes: dict[str, dict] = defaultdict(lambda: {
        "class_name": "",
        "namespaces": [],
        "base_classes": [],
        "constructors": [],
        "destructors": [],
        "methods": [],
        "virtual_methods": [],
        "vtable_skeletons": [],
        "rtti_vtables": [],
        "function_ids": [],
    })

    def _ensure_class(full_name: str) -> dict:
        cls = classes[full_name]
        if not cls["class_name"]:
            ns, short = _split_qualified_class_name(full_name)
            cls["class_name"] = short
            cls["namespaces"] = ns
        return cls

    for func in functions:
        fname = func.function_name or ""
        mangled = func.mangled_name or ""

        # Skip library functions when --app-only
        if library_names and (fname in library_names or mangled in library_names):
            continue

        info = parse_class_from_mangled(func.mangled_name)
        if info:
            full_name = info["full_qualified_name"]
            if not class_filter or class_filter.lower() in full_name.lower():
                cls = classes[full_name]
                cls["class_name"] = info["class_name"]
                cls["namespaces"] = info["namespaces"]
                if func.function_id not in cls["function_ids"]:
                    cls["function_ids"].append(func.function_id)

                entry = {
                    "name": info.get("method_name", info["class_name"]),
                    "function_id": func.function_id,
                    "signature": func.function_signature,
                    "signature_extended": func.function_signature_extended,
                    "mangled": func.mangled_name,
                }

                role = info["role"]
                if role == "constructor":
                    cls["constructors"].append(entry)
                elif role in ("destructor", "vdel_destructor"):
                    entry["role"] = role
                    cls["destructors"].append(entry)
                elif role == "vftable":
                    pass  # vtable symbol, not a method
                elif role == "method":
                    access = info.get("access", "unknown")
                    entry["access"] = access
                    if access == "public_virtual":
                        cls["virtual_methods"].append(entry)
                    cls["methods"].append(entry)

        # Extract validated vtable context classes, skeletons, and v0.9.16 rtti_vtable
        # metadata (even when mangled_name is unmangled sub_*).
        vtc = parse_json_safe(func.vtable_contexts)
        if not vtc or not isinstance(vtc, list):
            continue

        is_unmangled_sub = info is None and fname.startswith("sub_")
        is_vtable_slot = is_vtable_slot_function(func, guard_target_eas=guard_eas)

        for ctx in vtc:
            if not isinstance(ctx, dict):
                continue

            rtti_vt = ctx.get("rtti_vtable")
            rtti_cls_names: list[str] = []
            if isinstance(rtti_vt, dict):
                rtti_cls_names = parse_vtable_context_classes([{"rtti_vtable": rtti_vt}])
                for rtti_name in rtti_cls_names:
                    if app_only and _is_boilerplate_vtable_class(rtti_name):
                        continue
                    if class_filter and class_filter.lower() not in rtti_name.lower():
                        continue
                    rtti_cls = _ensure_class(rtti_name)
                    for bc in rtti_vt.get("base_classes") or []:
                        if isinstance(bc, str) and bc and bc not in rtti_cls["base_classes"]:
                            rtti_cls["base_classes"].append(bc)
                    rtti_meta = {
                        "address": rtti_vt.get("address", ctx.get("source_ea", "")),
                        "class_name": rtti_name,
                        "base_classes": [
                            bc for bc in (rtti_vt.get("base_classes") or [])
                            if isinstance(bc, str) and bc
                        ],
                        "subobject_offset": rtti_vt.get("subobject_offset", 0),
                        "slot_count": rtti_vt.get("slot_count", 0),
                        "source": rtti_vt.get("source", ""),
                    }
                    if rtti_meta not in rtti_cls["rtti_vtables"]:
                        rtti_cls["rtti_vtables"].append(rtti_meta)
                    if is_unmangled_sub and is_vtable_slot:
                        if func.function_id not in rtti_cls["function_ids"]:
                            rtti_cls["function_ids"].append(func.function_id)
                        sub_entry = {
                            "name": fname,
                            "function_id": func.function_id,
                            "signature": func.function_signature,
                            "signature_extended": func.function_signature_extended,
                            "mangled": func.mangled_name,
                            "access": "public_virtual",
                        }
                        if not any(m["function_id"] == func.function_id for m in rtti_cls["methods"]):
                            rtti_cls["virtual_methods"].append(sub_entry)
                            rtti_cls["methods"].append(sub_entry)

            for skel in ctx.get("reconstructed_classes", []):
                if not isinstance(skel, str) or not skel:
                    continue
                skel_cls_names = parse_vtable_context_classes([{"reconstructed_classes": [skel]}])
                if not skel_cls_names:
                    continue
                skel_cls_name = skel_cls_names[0]
                if app_only and _is_boilerplate_vtable_class(skel_cls_name):
                    continue
                if class_filter and class_filter.lower() not in skel_cls_name.lower():
                    continue
                skel_cls = _ensure_class(skel_cls_name)
                if skel not in skel_cls["vtable_skeletons"]:
                    skel_cls["vtable_skeletons"].append(skel)
                if is_vtable_slot and (
                    (info and info["full_qualified_name"] == skel_cls_name)
                    or (is_unmangled_sub and not rtti_cls_names)
                ):
                    if func.function_id not in skel_cls["function_ids"]:
                        skel_cls["function_ids"].append(func.function_id)
                    if is_unmangled_sub and not any(
                        m["function_id"] == func.function_id for m in skel_cls["methods"]
                    ):
                        sub_entry = {
                            "name": fname,
                            "function_id": func.function_id,
                            "signature": func.function_signature,
                            "signature_extended": func.function_signature_extended,
                            "mangled": func.mangled_name,
                            "access": "public_virtual",
                        }
                        skel_cls["virtual_methods"].append(sub_entry)
                        skel_cls["methods"].append(sub_entry)

    return {
        "module": file_info.file_name if file_info else "(unknown)",
        "total_classes": len(classes),
        "classes": dict(classes),
    }


def _print_hierarchy(result: dict) -> None:
    """Print hierarchy in human-readable format."""
    print(f"Module: {result['module']}")
    print(f"Classes: {result['total_classes']}\n")

    for full_name in sorted(result["classes"]):
        cls = result["classes"][full_name]
        ns = "::".join(cls["namespaces"]) + "::" if cls["namespaces"] else ""
        bases_suffix = f" : {', '.join(cls['base_classes'])}" if cls.get("base_classes") else ""
        print(f"{'=' * 70}")
        print(f"class {ns}{cls['class_name']}{bases_suffix}  ({len(cls['function_ids'])} functions)")
        print(f"{'=' * 70}")

        if cls.get("rtti_vtables"):
            print(f"\n  RTTI VTables ({len(cls['rtti_vtables'])}):")
            for rv in cls["rtti_vtables"][:5]:
                bases_str = f", bases=[{', '.join(rv['base_classes'])}]" if rv.get("base_classes") else ""
                print(
                    f"    {rv.get('address', '?')}: slots={rv.get('slot_count', 0)}, "
                    f"offset={rv.get('subobject_offset', 0)}, source={rv.get('source', '?')}{bases_str}"
                )

        if cls["constructors"]:
            print(f"\n  Constructors ({len(cls['constructors'])}):")
            for c in cls["constructors"]:
                sig = c.get("signature_extended") or c.get("signature") or ""
                print(f"    [{c['function_id']}] {sig}")

        if cls["destructors"]:
            print(f"\n  Destructors ({len(cls['destructors'])}):")
            for d in cls["destructors"]:
                sig = d.get("signature_extended") or d.get("signature") or ""
                role_tag = f" ({d['role']})" if d.get("role") == "vdel_destructor" else ""
                print(f"    [{d['function_id']}] {sig}{role_tag}")

        if cls["virtual_methods"]:
            print(f"\n  Virtual Methods ({len(cls['virtual_methods'])}):")
            for m in cls["virtual_methods"]:
                sig = m.get("signature", "")
                if len(sig) > 65:
                    sig = sig[:62] + "..."
                print(f"    [{m['function_id']}] {m['name']} -- {sig}")

        non_virtual = [m for m in cls["methods"] if m.get("access") != "public_virtual"]
        if non_virtual:
            print(f"\n  Other Methods ({len(non_virtual)}):")
            for m in non_virtual[:25]:
                sig = m.get("signature", "")
                if len(sig) > 65:
                    sig = sig[:62] + "..."
                print(f"    [{m['function_id']}] {m['name']} -- {sig}")
            if len(non_virtual) > 25:
                print(f"    ... {len(non_virtual) - 25} more")

        if cls["vtable_skeletons"]:
            print(f"\n  VTable Skeletons ({len(cls['vtable_skeletons'])}):")
            for skel in cls["vtable_skeletons"][:5]:
                lines = str(skel).split("\n") if isinstance(skel, str) else [str(skel)]
                for line in lines[:12]:
                    print(f"    {line}")
                if len(lines) > 12:
                    print(f"    ... ({len(lines)} lines total)")
            if len(cls["vtable_skeletons"]) > 5:
                print(f"    ... {len(cls['vtable_skeletons']) - 5} more skeletons")

        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extract class hierarchy from mangled names and vtable contexts.",
    )
    parser.add_argument("db_path", help="Path to the individual analysis DB")
    parser.add_argument("--class", dest="class_filter",
                        help="Filter by class name (case-insensitive substring)")
    parser.add_argument("--app-only", action="store_true",
                        help="Exclude library/boilerplate classes (WIL/STL/WRL/CRT/ETW)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)
    result = extract_hierarchy(db_path, args.class_filter, app_only=args.app_only)

    if args.json:
        emit_json(result, default=str)
    else:
        _print_hierarchy(result)


if __name__ == "__main__":
    main()
