#!/usr/bin/env python3
"""Look up functions by name across one or all extracted modules.

Usage:
    python lookup_function.py <function_name>
    python lookup_function.py <function_name> --module appinfo_dll
    python lookup_function.py --search <pattern>
    python lookup_function.py --search <pattern> --module appinfo.dll
    python lookup_function.py --from-file names.txt --json
    python lookup_function.py --from-file names.txt --json --module wesp.sys

Examples:
    # Exact lookup across all modules
    python lookup_function.py AiCheckSecureApplicationDirectory

    # Exact lookup in a specific module
    python lookup_function.py AiCheckSecureApplicationDirectory --module appinfo_dll

    # Search by substring (case-insensitive)
    python lookup_function.py --search "CheckSecure"

    # Search with regex
    python lookup_function.py --search "Ai.*Launch" --regex

    # JSON output for programmatic use
    python lookup_function.py --search "BatLoop" --json

Output:
    For each match: module name, .cpp file, library tag, and full path.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

from pathlib import Path

from _common import (
    apply_db_function_ids,
    filter_by_library,
    get_files,
    has_assembly,
    has_decompiled,
    list_extracted_modules,
    load_function_index,
    lookup_function as lookup_function_lib,
    resolve_function_batch,
    resolve_module_dir,
)
from helpers.errors import ErrorCode, emit_error, safe_parse_args
from helpers.function_index.index import (
    get_address as _entry_address,
    get_asm_files as _entry_asm_files,
    get_library_tag,
    get_primary_asm_file as _entry_primary_asm_file,
    is_flirt_lib as _entry_is_flirt_lib,
)
from helpers.json_output import emit_json, emit_json_list


def _parse_function_name_file(path: str) -> list[str]:
    raw = Path(path).read_text(encoding="utf-8")
    names = [n.strip() for n in raw.replace(",", "\n").splitlines() if n.strip()]
    if not names:
        emit_error(f"--from-file '{path}' contains no function names", ErrorCode.NO_DATA)
    return names


def lookup_exact(
    function_name: str,
    module_name: str | None = None,
    workspace_root: str | None = None,
) -> list[dict]:
    """Find exact function name matches."""
    results = lookup_function_lib(
        function_name,
        module_name=module_name,
        workspace_root=workspace_root,
    )
    for r in results:
        if all(k in r for k in ("is_flirt_lib", "address", "asm_file", "asm_file_path")):
            continue
        mod = r.get("module")
        if not mod:
            continue
        idx = load_function_index(mod, workspace_root=workspace_root, warn_on_missing=False)
        entry = idx.get(r.get("function_name", function_name)) if idx else None
        if entry is None:
            continue
        mod_dir = resolve_module_dir(mod, workspace_root)
        asm_files = _entry_asm_files(entry)
        primary_asm = _entry_primary_asm_file(entry)
        asm_file_path = (
            (str(mod_dir / primary_asm) if mod_dir else primary_asm)
            if primary_asm is not None else None
        )
        r.setdefault("asm_files", asm_files)
        r.setdefault("asm_file", primary_asm)
        r.setdefault("asm_file_path", asm_file_path)
        r.setdefault("address", _entry_address(entry))
        r.setdefault("is_flirt_lib", _entry_is_flirt_lib(entry))
        if r.get("library") is None:
            r["library"] = get_library_tag(entry)
    return results


def search_functions(
    pattern: str,
    module_name: str | None = None,
    use_regex: bool = False,
    app_only: bool = False,
    lib_only: bool = False,
    library: str | None = None,
    limit: int | None = None,
    workspace_root: str | None = None,
) -> list[dict]:
    """Search for functions matching a pattern."""
    results: list[dict] = []
    modules = [module_name] if module_name else list_extracted_modules(workspace_root)

    if use_regex:
        try:
            pat = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            emit_error(f"Invalid regex pattern: {e}", ErrorCode.INVALID_ARGS)
    else:
        pat_lower = pattern.lower()

    for mod in modules:
        index = load_function_index(mod, workspace_root=workspace_root)
        if index is None:
            continue

        filtered = filter_by_library(index, library=library, app_only=app_only, lib_only=lib_only)

        for func_name, entry in filtered.items():
            if use_regex:
                if not pat.search(func_name):
                    continue
            else:
                if pat_lower not in func_name.lower():
                    continue

            mod_dir = resolve_module_dir(mod, workspace_root)
            entry_files = get_files(entry)
            primary = entry_files[0] if entry_files else None
            if primary is None:
                file_path = None
            else:
                file_path = str(mod_dir / primary) if mod_dir else primary
            asm_files = _entry_asm_files(entry)
            primary_asm = _entry_primary_asm_file(entry)
            asm_file_path = (
                (str(mod_dir / primary_asm) if mod_dir else primary_asm)
                if primary_asm is not None else None
            )
            results.append({
                "function_name": func_name,
                "module": mod,
                "files": entry_files,
                "file": primary,
                "file_path": file_path,
                "asm_files": asm_files,
                "asm_file": primary_asm,
                "asm_file_path": asm_file_path,
                "address": _entry_address(entry),
                "is_flirt_lib": _entry_is_flirt_lib(entry),
                "library": get_library_tag(entry),
                "function_id": None,
                "has_decompiled": has_decompiled(entry),
                "has_assembly": has_assembly(entry),
            })

            if limit and len(results) >= limit:
                apply_db_function_ids(results, workspace_root=workspace_root)
                return results

    apply_db_function_ids(results, workspace_root=workspace_root)
    return results


def print_results(results: list[dict], as_json: bool = False) -> None:
    if as_json:
        emit_json_list("results", results)
        return

    if not results:
        print("No functions found.")
        return

    # Group by module for readability
    by_module: dict[str, list[dict]] = {}
    for r in results:
        by_module.setdefault(r["module"], []).append(r)

    for mod, funcs in sorted(by_module.items()):
        print(f"\n--- {mod} ({len(funcs)} match{'es' if len(funcs) != 1 else ''}) ---\n")
        for f in sorted(funcs, key=lambda x: x["function_name"]):
            lib_val = get_library_tag(f)
            lib_tag = f"  [{lib_val}]" if lib_val else ""
            function_id = f["function_id"] if f["function_id"] is not None else "?"
            decomp = "decompiled" if f["has_decompiled"] else "no-decompiled"
            assembly = "asm" if f["has_assembly"] else "no-asm"
            addr = f.get("address")
            addr_part = f"; addr={addr}" if addr else ""
            file_display = f["file"] or f.get("asm_file") or "(no decompiled output)"
            print(f"  {f['function_name']}{lib_tag}  [id={function_id}; {decomp}; {assembly}{addr_part}]")
            print(f"    -> {file_display}")

    total = len(results)
    mod_count = len(by_module)
    print(f"\n{total} function(s) found across {mod_count} module(s).")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Look up functions in function_index.json files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--function", "--name", dest="function_name", metavar="NAME",
                        help="Exact function name to look up")
    parser.add_argument("function_name_pos", nargs="?", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--search", dest="pattern", help="Search pattern (substring, case-insensitive)")
    parser.add_argument("--regex", action="store_true", help="Treat --search pattern as regex")
    parser.add_argument("--module", help="Restrict to a specific module (name or folder)")
    parser.add_argument("--app-only", action="store_true", help="Only application code (library=null)")
    parser.add_argument("--lib-only", action="store_true", help="Only library/boilerplate code")
    parser.add_argument("--library", help="Filter by library tag (WIL, STL, WRL, CRT, ETW/TraceLogging)")
    parser.add_argument("--limit", type=int, help="Maximum results to return")
    parser.add_argument(
        "--from-file",
        dest="from_file",
        metavar="PATH",
        help="Resolve a batch of function names from a file. Requires --json.",
    )
    parser.add_argument(
        "--skip-library",
        dest="skip_library",
        action="store_true",
        default=False,
        help="When resolving from --from-file, skip library-tagged entries.",
    )
    parser.add_argument(
        "--workspace-root",
        dest="workspace_root",
        help="Extraction root containing extracted_code/ and extracted_dbs/",
    )
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = safe_parse_args(parser)
    if args.function_name_pos and not args.function_name:
        args.function_name = args.function_name_pos

    if args.from_file:
        if not args.json:
            emit_error("--from-file requires --json", ErrorCode.INVALID_ARGS)
        names = _parse_function_name_file(args.from_file)
        skip_library = bool(args.skip_library) and not args.library
        result = resolve_function_batch(
            names,
            module_name=args.module,
            skip_library=skip_library,
            workspace_root=args.workspace_root,
        )
        if result.get("skipped_library"):
            import sys as _sys
            _sys.stderr.write(
                f"[warning] Skipped {result['skipped_library']} library-tagged "
                f"function(s) because --skip-library was set. Re-run without "
                f"--skip-library to include them.\n"
            )
        if args.library:
            result["functions"] = [
                f for f in result["functions"] if get_library_tag(f) == args.library
            ]
            result["resolved"] = len(result["functions"])
        emit_json(result)
        return

    if not args.function_name and not args.pattern:
        emit_error(
            "Provide a function_name, use --search <pattern>, or use --from-file <path>",
            ErrorCode.INVALID_ARGS,
        )

    if args.function_name:
        results = lookup_exact(
            args.function_name,
            module_name=args.module,
            workspace_root=args.workspace_root,
        )
        if not results and not args.json:
            print(f"No exact match for '{args.function_name}'. Trying substring search...\n")
            results = search_functions(
                args.function_name,
                module_name=args.module,
                app_only=args.app_only,
                lib_only=args.lib_only,
                library=args.library,
                limit=args.limit or 20,
                workspace_root=args.workspace_root,
            )
    else:
        results = search_functions(
            args.pattern,
            module_name=args.module,
            use_regex=args.regex,
            app_only=args.app_only,
            lib_only=args.lib_only,
            library=args.library,
            limit=args.limit,
            workspace_root=args.workspace_root,
        )

    print_results(results, as_json=args.json)


if __name__ == "__main__":
    main()
