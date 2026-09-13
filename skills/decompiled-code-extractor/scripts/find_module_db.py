#!/usr/bin/env python3
"""Find the analysis DB path for a module by name, extension, or list all modules.

Usage:
    python find_module_db.py <module_name>
    python find_module_db.py --ext .dll
    python find_module_db.py --list

Examples:
    python find_module_db.py appinfo.dll
    python find_module_db.py cmd.exe
    python find_module_db.py --ext .dll
    python find_module_db.py --list

Output:
    Prints matching module records with their DB paths and status.
"""

from __future__ import annotations

import argparse
import json
import sys

from pathlib import Path

from _common import WORKSPACE_ROOT, open_analyzed_files_db
from helpers import _resolve_tracking_db as _resolve_tracking_db_impl
from helpers.db_paths import workspace_root_from_tracking_db
from helpers.errors import emit_error, db_error_handler, safe_parse_args
from helpers.json_output import emit_json_list


def _resolve_workspace(workspace_root: str | None, tracking_db: str | None) -> Path:
    if workspace_root:
        return Path(workspace_root)
    if tracking_db:
        return workspace_root_from_tracking_db(tracking_db)
    return WORKSPACE_ROOT


def _resolve_tracking_db(workspace: Path) -> str:
    """Find the analyzed_files.db tracking database."""
    return _resolve_tracking_db_impl(workspace)


def _abs_analysis_db(workspace: Path, analysis_db_path: str | None) -> str:
    if not analysis_db_path:
        return ""
    candidate = Path(analysis_db_path)
    if candidate.is_absolute() and candidate.exists():
        return str(candidate)
    abs_path = workspace / analysis_db_path
    if abs_path.exists():
        return str(abs_path)
    under_dbs = workspace / "extracted_dbs" / Path(analysis_db_path).name
    if under_dbs.exists():
        return str(under_dbs)
    return analysis_db_path


def print_records(records: list, workspace: Path, label: str = "") -> None:
    if not records:
        print(f"No modules found{' for ' + label if label else ''}.")
        return

    if label:
        print(f"Modules matching '{label}':\n")

    print(f"{'Status':<10}  {'File Name':<30}  {'Extension':<8}  {'DB Path'}")
    print(f"{'-' * 10}  {'-' * 30}  {'-' * 8}  {'-' * 60}")
    for r in records:
        name = r.file_name or "(unknown)"
        ext = r.file_extension or ""
        db_path = r.analysis_db_path or "(not available)"
        if r.analysis_db_path:
            resolved = _abs_analysis_db(workspace, r.analysis_db_path)
            if resolved:
                db_path = resolved
        print(f"{r.status:<10}  {name:<30}  {ext:<8}  {db_path}")

    print(f"\n{len(records)} module(s) found.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Find the analysis DB path for a module.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("module_name", nargs="?", help="Module filename to search for (e.g., appinfo.dll)")
    group.add_argument("--ext", dest="extension", help="Search by file extension (e.g., .dll, .exe)")
    group.add_argument("--list", action="store_true", help="List all analyzed modules")
    parser.add_argument(
        "--module",
        dest="module_alias",
        help="Alias for the positional module filename (not a detached-workspace flag)",
    )
    parser.add_argument(
        "--workspace-root",
        dest="workspace_root",
        help="Extraction root containing extracted_code/ and extracted_dbs/",
    )
    parser.add_argument("--db", dest="tracking_db", help="Path to analyzed_files.db (auto-detected if omitted)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = safe_parse_args(parser)

    if args.module_alias:
        if args.module_name and args.module_name != args.module_alias:
            emit_error("Conflicting module names on the command line", "INVALID_ARGS")
        args.module_name = args.module_alias
        if args.extension or args.list:
            emit_error("--module cannot be combined with --ext or --list", "INVALID_ARGS")
    if not args.list and not args.extension and not args.module_name:
        emit_error("Provide a module name, --module, --ext, or --list", "INVALID_ARGS")

    workspace = _resolve_workspace(args.workspace_root, args.tracking_db)
    db_path = args.tracking_db or _resolve_tracking_db(workspace)
    if not db_path:
        emit_error(
            "Cannot locate analyzed_files.db tracking database. "
            "Provide --db <path> or ensure extracted_dbs/ exists.",
            "NOT_FOUND",
        )
        return

    with db_error_handler(db_path, "querying module tracking database"):
        with open_analyzed_files_db(db_path) as db:
            if args.list:
                records = db.get_all()
            elif args.extension:
                records = db.get_by_extension(args.extension)
            elif args.module_name:
                records = db.get_by_file_name(args.module_name)
                if not records:
                    records = db.search(name_contains=args.module_name)
            else:
                records = []

    if args.json:
        out = []
        for r in records:
            out.append({
                "file_name": r.file_name,
                "file_extension": r.file_extension,
                "status": r.status,
                "analysis_db_path": r.analysis_db_path or "",
            })
        emit_json_list("modules", out)
    else:
        label = ""
        if args.extension:
            label = args.extension
        elif args.module_name:
            label = args.module_name
        print_records(records, workspace, label=label)


if __name__ == "__main__":
    main()
