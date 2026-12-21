#!/usr/bin/env python3
"""Workspace-agnostic wrapper for offline identifier lookup CLIs.

Discovers read-only lookup scripts under ``<workspace_root>/tools/*/scripts/*_lookup.py``
(or an explicit ``--tool`` / ``workspace_lookup.tool_path`` config override), forwards all
tool-specific flags and positional queries verbatim, and normalizes ``--json`` output to
satisfy the DeepExtract JSON contract (always including a top-level ``"status"`` key).

Usage:
    python .claude/skills/workspace-lookup/scripts/run_lookup.py --list-tools --json
    python .claude/skills/workspace-lookup/scripts/run_lookup.py -- --self-test
    python .claude/skills/workspace-lookup/scripts/run_lookup.py --json <tool-args...>
    python .claude/skills/workspace-lookup/scripts/run_lookup.py --tool tools/foo/scripts/foo_lookup.py -- <args...>
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from _common import (  # noqa: E402
    ErrorCode,
    WORKSPACE_ROOT,
    emit_error,
    emit_json,
    get_config_value,
)


def _is_contained(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def discover_lookup_tools(workspace_root: Path) -> list[Path]:
    """Return sorted regular ``*_lookup.py`` files under ``<workspace_root>/tools/*/scripts/``."""
    tools_dir = workspace_root / "tools"
    if not tools_dir.is_dir():
        return []
    found: list[Path] = []
    for candidate in sorted(tools_dir.glob("*/scripts/*_lookup.py"), key=lambda p: p.as_posix().lower()):
        if not candidate.is_file() or candidate.is_symlink():
            continue
        if not _is_contained(candidate, tools_dir):
            continue
        found.append(candidate.resolve())
    return found


def resolve_lookup_tool(
    workspace_root: Path,
    explicit_tool: str | None = None,
) -> Path:
    """Resolve a single lookup CLI path or emit a structured error."""
    raw_override = explicit_tool
    if not raw_override:
        cfg_val = get_config_value("workspace_lookup.tool_path", "")
        if isinstance(cfg_val, str) and cfg_val.strip():
            raw_override = cfg_val.strip()

    if raw_override:
        cand = Path(raw_override)
        if not cand.is_absolute():
            cand = workspace_root / cand
        if not cand.exists():
            emit_error(f"Lookup tool not found: {cand}", ErrorCode.NOT_FOUND)
        if not cand.is_file() or cand.suffix.lower() != ".py":
            emit_error(f"Lookup tool must be a regular .py file: {cand}", ErrorCode.INVALID_ARGS)
        return cand.resolve()

    discovered = discover_lookup_tools(workspace_root)
    if not discovered:
        emit_error(
            f"No workspace lookup CLI found under {workspace_root / 'tools' / '*' / 'scripts' / '*_lookup.py'}. "
            "Pass --tool <path> or generate a workspace lookup tool first.",
            ErrorCode.NOT_FOUND,
        )
    if len(discovered) > 1:
        names = ", ".join(p.as_posix() for p in discovered)
        emit_error(
            f"Multiple workspace lookup CLIs found ({names}); pass --tool <path> or run --list-tools.",
            ErrorCode.AMBIGUOUS,
        )
    return discovered[0]


def _normalize_forwarded_args(raw_forwarded: list[str], *, want_json: bool) -> list[str]:
    forwarded = list(raw_forwarded)
    if forwarded and forwarded[0] == "--":
        forwarded = forwarded[1:]
    if want_json and "--json" not in forwarded:
        forwarded.append("--json")
    return forwarded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Discover and invoke a workspace-local offline lookup CLI.",
        add_help=True,
    )
    parser.add_argument("--tool", default=None, help="Explicit path to a workspace lookup .py CLI.")
    parser.add_argument("--workspace", default=None, help="Workspace root path (default: auto-detected).")
    parser.add_argument("--list-tools", action="store_true", help="List discovered workspace lookup CLIs and exit.")
    parser.add_argument("--timeout", type=int, default=30, help="Subprocess timeout in seconds (default: 30).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit normalized JSON envelope.")

    args, unknown = parser.parse_known_args(argv)

    if args.timeout <= 0:
        emit_error(f"--timeout must be a positive integer, got {args.timeout}", ErrorCode.INVALID_ARGS)

    ws_root = Path(args.workspace).resolve() if args.workspace else WORKSPACE_ROOT.resolve()
    if not ws_root.is_dir():
        emit_error(f"Workspace root not found: {ws_root}", ErrorCode.NOT_FOUND)

    if args.list_tools:
        tools = discover_lookup_tools(ws_root)
        rel_tools = [
            p.relative_to(ws_root).as_posix() if _is_contained(p, ws_root) else p.as_posix()
            for p in tools
        ]
        if args.as_json:
            emit_json({
                "status": "ok",
                "workspace": str(ws_root),
                "count": len(rel_tools),
                "tools": rel_tools,
            })
        else:
            if not rel_tools:
                print("No workspace lookup CLIs found under tools/*/scripts/*_lookup.py.")
            else:
                for rel in rel_tools:
                    print(rel)
        return 0

    tool_path = resolve_lookup_tool(ws_root, explicit_tool=args.tool)
    forwarded = _normalize_forwarded_args(unknown, want_json=args.as_json)

    cmd = [sys.executable, str(tool_path), *forwarded]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(ws_root),
            timeout=args.timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        emit_error(
            f"Lookup tool timed out after {args.timeout}s: {tool_path.name}",
            ErrorCode.UNKNOWN,
        )
    except OSError as exc:
        emit_error(f"Failed to execute lookup tool {tool_path}: {exc}", ErrorCode.UNKNOWN)

    # Preserve child stderr verbatim (never suppress stderr).
    if proc.stderr:
        sys.stderr.write(proc.stderr)
        sys.stderr.flush()

    if args.as_json:
        raw_out = proc.stdout.strip()
        parsed: Any = raw_out
        if raw_out:
            try:
                parsed = json.loads(raw_out)
            except json.JSONDecodeError:
                parsed = {"raw_output": raw_out}
        else:
            parsed = {}
        rel_tool = (
            tool_path.relative_to(ws_root).as_posix()
            if _is_contained(tool_path, ws_root)
            else tool_path.as_posix()
        )
        emit_json({
            "status": "ok" if proc.returncode == 0 else "error",
            "tool": rel_tool,
            "exit_code": proc.returncode,
            "result": parsed,
        })
        return proc.returncode

    if proc.stdout:
        sys.stdout.write(proc.stdout)
        sys.stdout.flush()
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
