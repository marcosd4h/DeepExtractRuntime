#!/usr/bin/env python3
# ruff: noqa: E402, I001
"""Create a minimal grind-proof scratchpad aligned with a fresh *_latest.txt pointer.

Used by live omp grind+scratchpad proofs so the agent (or a one-shot helper
call) produces a pad that ``grind-until-done.py`` will select:

- ``workflow_id`` matches the basename of the most recent ``*_latest.txt`` pointer
- two unchecked items and ``IN_PROGRESS`` status
- ``session_id`` from ``AGENT_SESSION_ID`` (or ``--session-id``)
- scratchpad resolved via ``helpers.session_utils.scratchpad_path`` with
  strict path-traversal protection.

No secrets. Standard Python only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

_AGENT = Path(__file__).resolve().parents[1]
if str(_AGENT) not in sys.path:
    sys.path.insert(0, str(_AGENT))

from helpers.omp_claude_hooks_bridge import resolve_runtime_layout  # noqa: E402
from helpers.session_utils import scratchpad_path  # noqa: E402

WORKFLOW_ID = "omp_grind_live_proof_20260928"
POINTER_NAME = "omp_grind_proof_latest.txt"


def pointer_dir(workspace: Path | None = None) -> Path:
    """Directory that holds the ``*_latest.txt`` pointer for this runtime."""
    layout = resolve_runtime_layout(workspace) if workspace is not None else None
    agent = layout.agent_dir if layout is not None else _AGENT
    project = layout.project_root if layout is not None else _AGENT.parent
    if agent.name == ".claude":
        return agent / "workspace"
    if project != project.parent and (project / ".claude").is_dir():
        return project / ".claude" / "workspace"
    return agent / "workspace"


def _resolve_pad_path(session_id: str, agent_dir: Path | None = None) -> Path:
    """Resolve session scratchpad path with path-traversal protection."""
    if agent_dir is None or agent_dir.resolve() == _AGENT.resolve():
        return scratchpad_path(session_id)
    try:
        return scratchpad_path(session_id, agent_dir=agent_dir)  # type: ignore[call-arg]
    except TypeError:
        base_dir = (agent_dir / "hooks" / "scratchpads").resolve()
        candidate = agent_dir / "hooks" / "scratchpads" / f"{session_id}.md"
        try:
            candidate.resolve().relative_to(base_dir)
        except (ValueError, OSError) as exc:
            raise ValueError(
                f"Invalid session_id {session_id!r}: resolved path escapes "
                f"scratchpads directory"
            ) from exc
        return candidate


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--session-id",
        default=os.environ.get("AGENT_SESSION_ID") or "",
        help="Session id (default: AGENT_SESSION_ID env)",
    )
    ap.add_argument(
        "--workflow-id",
        default=WORKFLOW_ID,
        help=f"workflow_id / run dir basename (default: {WORKFLOW_ID})",
    )
    ap.add_argument(
        "--workspace",
        default=None,
        help="Optional project workspace root for detached runtime resolution",
    )
    args = ap.parse_args(argv)
    sid = (args.session_id or "").strip()
    if not sid:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "AGENT_SESSION_ID unset; pass --session-id from omp session",
                }
            ),
            file=sys.stderr,
        )
        return 2

    ws_arg = Path(args.workspace) if args.workspace else None
    layout = resolve_runtime_layout(ws_arg) if ws_arg is not None else None
    agent_dir = layout.agent_dir if layout is not None else _AGENT

    try:
        pad_path = _resolve_pad_path(sid, agent_dir=agent_dir)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2

    workflow_id = args.workflow_id.strip()
    if not workflow_id or "/" in workflow_id or "\\" in workflow_id or ".." in workflow_id:
        print(
            json.dumps({"ok": False, "error": f"Invalid workflow_id: {workflow_id!r}"}),
            file=sys.stderr,
        )
        return 2

    workspace = pointer_dir(ws_arg)
    run_dir = workspace / workflow_id
    run_dir.mkdir(parents=True, exist_ok=True)
    marker = run_dir / "grind_live_proof.json"
    marker.write_text(
        json.dumps(
            {
                "purpose": "omp grind+scratchpad live proof",
                "workflow_id": workflow_id,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "session_id": sid,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    pointer = workspace / POINTER_NAME
    pointer.write_text(f".claude/workspace/{workflow_id}\n", encoding="utf-8")
    os.utime(pointer, None)

    content = (
        "# Task: omp grind live proof (scratchpad + session_stop continue)\n"
        "\n"
        "## Items\n"
        "- [ ] Proof item A: confirm grind finds this scratchpad on session_stop\n"
        "- [ ] Proof item B: confirm omp continue_session while unchecked remain\n"
        "\n"
        "## Status\n"
        "IN_PROGRESS\n"
    )
    pad_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_pad = pad_path.with_suffix(".md.tmp")
    tmp_pad.write_text(content, encoding="utf-8")
    os.replace(tmp_pad, pad_path)

    out = {
        "ok": True,
        "scratchpad_path": str(pad_path),
        "workflow_id": workflow_id,
        "session_id": sid,
        "pointer": str(pointer),
        "run_dir": str(run_dir),
        "unchecked_items": 2,
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
