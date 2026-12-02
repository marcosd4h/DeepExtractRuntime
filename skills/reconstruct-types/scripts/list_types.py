#!/usr/bin/env python3
"""List all class/struct types discovered in a module's analysis database.

Usage:
    python list_types.py <db_path>
    python list_types.py <db_path> --with-vtables
    python list_types.py <db_path> --json

Examples:
    python list_types.py extracted_dbs/appinfo_dll_e98d25a9e8.db
    python list_types.py extracted_dbs/appinfo_dll_e98d25a9e8.db --with-vtables
    python list_types.py extracted_dbs/appinfo_dll_e98d25a9e8.db --json

Output:
    Discovered class/struct types with method counts, constructor/destructor
    indicators, and optional vtable availability.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))
from _common import WORKSPACE_ROOT, parse_class_from_mangled, parse_json_safe, resolve_db_path

from helpers import open_individual_analysis_db, load_function_index_for_db, filter_by_library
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


def _extract_skeleton_methods(skeleton: str) -> list[str]:
    """Extract callable virtual method names from a validated skeleton."""
    methods: list[str] = []
    for line in skeleton.splitlines():
        line = line.strip()
        if not line.startswith("virtual ") or "`RTTI Complete Object Locator'" in line:
            continue
        text = line.removeprefix("virtual ").strip()
        text = re.sub(r"\s*=\s*0\s*;?\s*$", "", text).rstrip(";").strip()
        if "`scalar deleting destructor'" in text:
            m_name = "(sdel) scalar deleting destructor"
        elif "`vector deleting destructor'" in text:
            m_name = "(vdel) vector deleting destructor"
        else:
            m = re.search(r"(~?\w+)\s*\(", text)
            m_name = m.group(1) if m else text
        if m_name and m_name not in methods:
            methods.append(m_name)
    return methods


def main() -> None:
    parser = argparse.ArgumentParser(
        description="List discovered C++ types in a module analysis database.",
    )
    parser.add_argument("db_path", help="Path to the individual analysis DB")
    parser.add_argument("--with-vtables", action="store_true",
                        help="Check for vtable contexts (slower, reads all function data)")
    parser.add_argument("--app-only", action="store_true",
                        help="Exclude library/boilerplate classes (WIL/STL/WRL/CRT/ETW)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = safe_parse_args(parser)

    db_path = resolve_db_path(args.db_path)

    with db_error_handler(db_path, "listing types"):
        with open_individual_analysis_db(db_path) as db:
            file_info = db.get_file_info()
            functions = db.get_all_functions()
            guard_eas = db.get_cfg_guard_target_eas()

    # Build library names set for --app-only filtering
    library_names: set[str] = set()
    if args.app_only:
        function_index = load_function_index_for_db(db_path)
        if function_index:
            library_names = {k for k, v in function_index.items() if is_library_function(v)}

    # Build class map from mangled names + validated vtable_contexts / rtti_vtable
    classes: dict[str, dict] = defaultdict(lambda: {
        "methods": [], "has_constructor": False, "has_destructor": False,
        "has_vdel_destructor": False, "has_vtable_symbol": False,
        "has_vtable_context": False, "namespaces": [], "function_ids": [],
        "base_classes": [], "rtti_vtables": [],
    })

    for func in functions:
        fname = func.function_name or ""
        mangled = func.mangled_name or ""

        # Skip library functions when --app-only
        if library_names and (fname in library_names or mangled in library_names):
            continue

        info = parse_class_from_mangled(func.mangled_name)
        if info:
            full_name = info["full_qualified_name"]
            cls = classes[full_name]
            cls["namespaces"] = info["namespaces"]
            if func.function_id not in cls["function_ids"]:
                cls["function_ids"].append(func.function_id)

            role = info["role"]
            if role == "constructor":
                cls["has_constructor"] = True
                cls["methods"].append(f"(ctor) {info['class_name']}")
            elif role == "destructor":
                cls["has_destructor"] = True
                cls["methods"].append(f"(dtor) ~{info['class_name']}")
            elif role == "vdel_destructor":
                cls["has_vdel_destructor"] = True
                cls["methods"].append(f"(vdel) ~{info['class_name']}")
            elif role == "vftable":
                cls["has_vtable_symbol"] = True
            elif role == "method":
                cls["methods"].append(info["method_name"])

            if args.with_vtables and parse_vtable_context_classes(func.vtable_contexts):
                cls["has_vtable_context"] = True

        # Consume validated vtable_contexts and v0.9.16 rtti_vtable even when
        # mangled_name is unmangled (sub_*).
        if not func.vtable_contexts or func.vtable_contexts == "[]":
            continue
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
                    if args.app_only and (
                        rtti_name == "type_info" or rtti_name.startswith(_BOILERPLATE_CLASS_PREFIXES)
                    ):
                        continue
                    vt_cls = classes[rtti_name]
                    if not vt_cls["namespaces"]:
                        ns, _ = _split_qualified_class_name(rtti_name)
                        vt_cls["namespaces"] = ns
                    vt_cls["has_vtable_context"] = True
                    vt_cls["has_vtable_symbol"] = True
                    for bc in rtti_vt.get("base_classes") or []:
                        if isinstance(bc, str) and bc and bc not in vt_cls["base_classes"]:
                            vt_cls["base_classes"].append(bc)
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
                    if rtti_meta not in vt_cls["rtti_vtables"]:
                        vt_cls["rtti_vtables"].append(rtti_meta)
                    if is_unmangled_sub and is_vtable_slot:
                        if func.function_id not in vt_cls["function_ids"]:
                            vt_cls["function_ids"].append(func.function_id)
                        if fname not in vt_cls["methods"]:
                            vt_cls["methods"].append(fname)

            for skel in ctx.get("reconstructed_classes", []):
                if not isinstance(skel, str) or not skel:
                    continue
                skel_cls_names = parse_vtable_context_classes([{"reconstructed_classes": [skel]}])
                if not skel_cls_names:
                    continue
                skel_cls_name = skel_cls_names[0]
                if args.app_only and (
                    skel_cls_name == "type_info" or skel_cls_name.startswith(_BOILERPLATE_CLASS_PREFIXES)
                ):
                    continue
                vt_cls = classes[skel_cls_name]
                if not vt_cls["namespaces"]:
                    ns, _ = _split_qualified_class_name(skel_cls_name)
                    vt_cls["namespaces"] = ns
                vt_cls["has_vtable_context"] = True
                for m_name in _extract_skeleton_methods(skel):
                    if m_name not in vt_cls["methods"]:
                        vt_cls["methods"].append(m_name)
                if is_vtable_slot and (
                    (info and info["full_qualified_name"] == skel_cls_name)
                    or (is_unmangled_sub and not rtti_cls_names)
                ):
                    if func.function_id not in vt_cls["function_ids"]:
                        vt_cls["function_ids"].append(func.function_id)
                    if is_unmangled_sub and fname not in vt_cls["methods"]:
                        vt_cls["methods"].append(fname)

    if not classes:
        if args.json:
            emit_json({
                "module": file_info.file_name if file_info else "(unknown)",
                "total_classes": 0,
                "classes": [],
            })
        else:
            print("No C++ classes found in this module.")
        return

    sorted_classes = sorted(classes.items(), key=lambda x: len(x[1]["methods"]), reverse=True)

    if args.json:
        output = {
            "module": file_info.file_name if file_info else "(unknown)",
            "total_classes": len(sorted_classes),
            "classes": [],
        }
        for name, data in sorted_classes:
            entry = {
                "class_name": name,
                "method_count": len(data["methods"]),
                "methods": data["methods"],
                "has_constructor": data["has_constructor"],
                "has_destructor": data["has_destructor"],
                "has_vdel_destructor": data["has_vdel_destructor"],
                "has_vtable_symbol": data["has_vtable_symbol"],
                "namespaces": data["namespaces"],
                "function_ids": data["function_ids"],
                "base_classes": data["base_classes"],
                "rtti_vtables": data["rtti_vtables"],
            }
            if args.with_vtables:
                entry["has_vtable_context"] = data["has_vtable_context"]
            output["classes"].append(entry)
        emit_json(output)
    else:
        module_name = file_info.file_name if file_info else "(unknown)"
        print(f"Module: {module_name}")
        print(f"Total functions: {len(functions)}")
        print(f"C++ classes found: {len(sorted_classes)}\n")

        header = f"{'Class Name':<45} {'Methods':>7}  {'Ctor':>4}  {'Dtor':>4}  {'VDel':>4}  {'VTbl':>4}"
        if args.with_vtables:
            header += f"  {'VCtx':>4}"
        print(header)
        print("-" * len(header))

        for name, data in sorted_classes:
            display = name if len(name) <= 45 else name[:42] + "..."
            line = f"{display:<45} {len(data['methods']):>7}"
            line += f"  {'yes' if data['has_constructor'] else '':>4}"
            line += f"  {'yes' if data['has_destructor'] else '':>4}"
            line += f"  {'yes' if data['has_vdel_destructor'] else '':>4}"
            line += f"  {'yes' if data['has_vtable_symbol'] else '':>4}"
            if args.with_vtables:
                line += f"  {'yes' if data['has_vtable_context'] else '':>4}"
            print(line)

        print(f"\n{len(sorted_classes)} class(es) found.")


if __name__ == "__main__":
    main()
