#!/usr/bin/env python3
"""CLI for slash-command preflight validation (no PYTHONPATH required).

Portable flags only. Does not accept scanner persist flags
(``--workspace-dir`` / ``--workspace-step``) or lab flags
(``--target`` / ``--regression``).

Usage::

    python helpers/validate_command_args.py triage --module appinfo.dll --json
    python helpers/validate_command_args.py explain --module appinfo.dll \\
        --function Foo --workspace-root /path/to/extraction --json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from helpers.command_validation import (
    load_function_names_from_file,
    parse_function_name_list,
    validate_command_args,
    validate_functions_list,
)
from helpers.errors import ErrorCode, emit_error, safe_parse_args
from helpers.json_output import emit_json


def _public_command_list() -> str:
    from helpers.command_validation import _COMMAND_REQUIREMENTS
    return ", ".join(sorted(_COMMAND_REQUIREMENTS))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="validate_command_args",
        description=(
            "Validate slash-command arguments before skill scripts run. "
            "Self-bootstraps helpers imports; no PYTHONPATH required."
        ),
    )
    parser.add_argument("command", help="Slash command name (e.g. triage, explain, audit).")
    parser.add_argument("--module", default=None, help="Target module name.")
    parser.add_argument("--function", default=None, help="Single function name.")
    parser.add_argument(
        "--functions",
        default=None,
        metavar="NAMES",
        help="Comma-separated function list (mutually exclusive with --function / --functions-file).",
    )
    parser.add_argument(
        "--functions-file",
        dest="functions_file",
        default=None,
        metavar="FILE",
        help="Plain-text file of function names (mutually exclusive with --function / --functions).",
    )
    parser.add_argument("--depth", type=int, default=None, help="Optional callgraph depth.")
    parser.add_argument(
        "--workspace-root",
        dest="workspace_root",
        default=None,
        help="Extraction root containing extracted_code/ and extracted_dbs/.",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON to stdout.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = safe_parse_args(parser, argv)

    func_flags = [bool(args.function), bool(args.functions), bool(args.functions_file)]
    if sum(func_flags) > 1:
        emit_error(
            "--function, --functions, and --functions-file are mutually exclusive",
            ErrorCode.INVALID_ARGS,
        )

    workspace_root = Path(args.workspace_root) if args.workspace_root else None

    cmd_args: dict = {}
    if args.module is not None:
        cmd_args["module"] = args.module
    if args.function is not None:
        cmd_args["function"] = args.function
    if args.depth is not None:
        cmd_args["depth"] = args.depth

    result = validate_command_args(args.command, cmd_args, workspace_root=workspace_root)

    names: list[str] | None = None
    if args.functions:
        names = parse_function_name_list(args.functions)
    elif args.functions_file:
        names, err, code = load_function_names_from_file(args.functions_file)
        if err:
            emit_error(err, code or ErrorCode.INVALID_ARGS)

    db_path = result.resolved.get("db_path")
    if names is not None and db_path:
        list_result = validate_functions_list(db_path, names)
        result.errors.extend(list_result.errors)
        result.error_codes.extend(list_result.error_codes)
        result.warnings.extend(list_result.warnings)
        result.resolved.update(list_result.resolved)
        if not list_result.ok:
            result.ok = False

    if result.warnings:
        for warning in result.warnings:
            print(f"Warning: {warning}", file=sys.stderr)
            if warning.startswith("Unknown command"):
                print(f"Warning: known commands: {_public_command_list()}", file=sys.stderr)

    safe_resolved = result.json_safe_resolved()
    payload = {
        "status": "ok" if result.ok else "error",
        "ok": result.ok,
        "command": args.command,
        "errors": result.errors,
        "error_codes": result.error_codes,
        "warnings": result.warnings,
        "resolved": safe_resolved,
        "db_path": safe_resolved.get("db_path"),
        "module_name": safe_resolved.get("module_name"),
    }

    if not result.ok:
        msg = "; ".join(result.errors) if result.errors else "validation failed"
        code = ErrorCode.INVALID_ARGS
        if result.error_codes:
            first = result.error_codes[0]
            try:
                code = ErrorCode(first)
            except ValueError:
                code = ErrorCode.UNKNOWN
        emit_error(msg, code)

    if args.json:
        emit_json(payload)
    else:
        print(f"ok={result.ok}")
        for key, value in safe_resolved.items():
            print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
