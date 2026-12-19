#!/usr/bin/env python3
"""Cleanup utility for workspace run directories and stale state files.

Usage:
    python .claude/helpers/cleanup_workspace.py [--older-than DAYS] [--dry-run] [--workspace-root PATH] [--agent-dir PATH] [--json]
"""

from __future__ import annotations

import argparse
import shutil
import sys
import time
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
_RUNTIME_ROOT = _SCRIPT_DIR.parent
if str(_RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(_RUNTIME_ROOT))

from helpers.errors import emit_error, log_warning, safe_parse_args  # noqa: E402
from helpers.json_output import emit_json  # noqa: E402
from helpers.progress import status_message  # noqa: E402


def cleanup_workspace(
    older_than_days: int,
    dry_run: bool = False,
    workspace_root: Path | None = None,
    agent_dir: Path | None = None,
) -> dict[str, int]:
    """Remove workspace run directories and stale state files older than *older_than_days*.

    Resolution rules for ``eff_agent_dir``:
      1. When *agent_dir* is explicitly provided (e.g. from ``hooks/cleanup-workspace.py``),
         ``eff_agent_dir = Path(agent_dir)``.  Cleans ``eff_agent_dir / "workspace"`` (when
         present), ``eff_agent_dir / "agents/*/state/*.json"``, ``eff_agent_dir / "cache"``,
         and ``eff_agent_dir / "cache/findings.db"``.
      2. When *agent_dir* is ``None`` and *workspace_root* is provided,
         ``eff_agent_dir = Path(workspace_root) / ".claude"`` (never falling back to
         ``_RUNTIME_ROOT``).  If ``eff_agent_dir / "workspace"`` does not exist, returns
         ``{"runs_deleted": 0, "states_deleted": 0}`` cleanly.
      3. When both *workspace_root* and *agent_dir* are ``None``, resolves
         ``workspace_root = _auto_workspace_root()`` and selects ``workspace_root / ".claude"``
         if it exists, else ``_RUNTIME_ROOT``.

    Returns a dict with ``runs_deleted`` and ``states_deleted`` counts (plus
    ``cache_evicted`` and ``findings_purged`` when executed).
    """
    explicit_agent_dir = agent_dir is not None

    if explicit_agent_dir:
        eff_agent_dir = Path(agent_dir)
    elif workspace_root is not None:
        eff_agent_dir = Path(workspace_root) / ".claude"
    else:
        from helpers.db_paths import _auto_workspace_root
        resolved_ws = _auto_workspace_root()
        eff_agent_dir = (
            (resolved_ws / ".claude")
            if (resolved_ws / ".claude").is_dir()
            else _RUNTIME_ROOT
        )

    workspace_dir = eff_agent_dir / "workspace"
    result: dict[str, int] = {"runs_deleted": 0, "states_deleted": 0}

    if not explicit_agent_dir and not workspace_dir.exists():
        log_warning(f"Workspace directory not found: {workspace_dir}", "NOT_FOUND")
        return result

    if explicit_agent_dir and not eff_agent_dir.is_dir():
        log_warning(f"Agent directory not found: {eff_agent_dir}", "NOT_FOUND")
        return result

    cutoff_time = time.time() - (older_than_days * 86400)

    deleted_count = 0
    if workspace_dir.is_dir():
        status_message(f"Cleaning up workspace runs older than {older_than_days} days...")
        for run_dir in workspace_dir.iterdir():
            if not run_dir.is_dir():
                continue

            try:
                dir_mtime = run_dir.stat().st_mtime
            except OSError:
                continue

            if dir_mtime < cutoff_time:
                if dry_run:
                    status_message(f"[DRY RUN] Would delete: {run_dir.name}")
                else:
                    try:
                        shutil.rmtree(run_dir)
                        status_message(f"Deleted: {run_dir.name}")
                        deleted_count += 1
                    except OSError as e:
                        log_warning(f"Error deleting {run_dir.name}: {e}", "UNKNOWN")

        status_message(f"Cleanup complete. Deleted {deleted_count} run directories.")
    result["runs_deleted"] = deleted_count

    state_deleted = 0
    agents_dir = eff_agent_dir / "agents"
    if agents_dir.exists():
        status_message("Cleaning up stale agent state files...")
        for sub_agent_dir in agents_dir.iterdir():
            if not sub_agent_dir.is_dir():
                continue
            state_dir = sub_agent_dir / "state"
            if not state_dir.exists():
                continue
            for state_file in state_dir.glob("*.json"):
                try:
                    if state_file.stat().st_mtime < cutoff_time:
                        if dry_run:
                            status_message(f"[DRY RUN] Would delete state: {sub_agent_dir.name}/{state_file.name}")
                        else:
                            try:
                                state_file.unlink()
                                status_message(f"Deleted state: {sub_agent_dir.name}/{state_file.name}")
                                state_deleted += 1
                            except OSError as e:
                                log_warning(f"Error deleting state {state_file.name}: {e}", "UNKNOWN")
                except OSError:
                    continue
        status_message(f"State cleanup complete. Deleted {state_deleted} files.")
    result["states_deleted"] = state_deleted

    cache_root = eff_agent_dir / "cache"
    if not dry_run:
        from helpers.cache import evict_stale
        eviction = evict_stale(cache_root=cache_root)
        result["cache_evicted"] = eviction["evicted"]
    else:
        result["cache_evicted"] = 0

    if not dry_run:
        try:
            from helpers.findings_store import purge_old_findings
            from helpers.config import get_config_value
            retention_days = get_config_value("findings_store.retention_days", default=30)
            purged = purge_old_findings(
                older_than_days=max(1, int(retention_days)),
                db_path=cache_root / "findings.db",
            )
            result["findings_purged"] = purged
        except Exception:
            pass
    else:
        result["findings_purged"] = 0

    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Cleanup old workspace runs.")
    parser.add_argument("--older-than", type=int, default=7, help="Delete runs older than N days (default: 7)")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be deleted without actually deleting")
    parser.add_argument("--workspace-root", type=Path, default=None, help="Target workspace root directory")
    parser.add_argument("--agent-dir", type=Path, default=None, help="Explicit runtime/agent directory (.claude or DeepExtractRuntime)")
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout")
    args = safe_parse_args(parser)

    result = cleanup_workspace(
        args.older_than,
        args.dry_run,
        workspace_root=args.workspace_root,
        agent_dir=args.agent_dir,
    )

    if args.json:
        emit_json({"status": "ok", "dry_run": args.dry_run, **result})
    else:
        total = result["runs_deleted"] + result["states_deleted"] + result.get("cache_evicted", 0)
        status_message(f"Total deleted: {total} items (cache evicted: {result.get('cache_evicted', 0)})")


if __name__ == "__main__":
    main()
