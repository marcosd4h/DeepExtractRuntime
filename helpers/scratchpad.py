"""Scratchpad lifecycle management for the grind-loop protocol.

This module is the single entry point for agents creating, updating, and
closing scratchpads. It enforces three invariants that the previous
"agent writes a file with whatever name it wants" approach violated:

1. **Session ID correlation**: the scratchpad filename MUST match the
   session ID that the stop hook resolves, so the hook can find it.
   ``create_scratchpad()`` resolves the session ID from the environment
   or the caller, and writes the scratchpad to
   ``.claude/hooks/scratchpads/{session_id}_{workflow_id}.md``. The previous
   ``work/.session_id`` singleton-file fallback was removed (it was a
   shared mutable singleton that caused cross-session scratchpad hijack);
   callers MUST pass ``session_id`` explicitly from the injected
   context header when the ``AGENT_SESSION_ID`` env var is unavailable
   (common on Cursor, where env propagation from the sessionStart hook
   to the agent's Shell does not occur).

2. **Explicit registration**: the scratchpad path is registered in
   ``.claude/hooks/scratchpads/.registry/{session_id}.json`` so the stop hook can
   find the scratchpad even if the agent used a non-standard filename
   (e.g. a descriptive name for human readability).

3. **Fail-fast validation**: if the session ID cannot be determined,
   ``create_scratchpad()`` raises ``ScriptError`` immediately, rather
   than silently producing a scratchpad that the stop hook will never
   find. The caller can pass ``skip_grind=True`` to proceed without the
   grind loop if it is intentionally not needed. Additionally, any
   resolved ``session_id`` (explicit, env, or skip_grind) is validated
   with ``_is_valid_session_id`` so that placeholder literals (e.g.
   an unsubstituted ``"<SID>"`` from a scanner command snippet) and
   degenerate values raise ``ScriptError`` instead of silently creating
   a bogus-keyed scratchpad that the grind loop would never find.

    Usage (agent code)::

        from helpers.scratchpad import create_scratchpad, update_scratchpad, close_scratchpad

        # At task start:
        path = create_scratchpad("Logic scan dns.exe policy engine (54 roots, depth 6)")
        # path is .claude/hooks/scratchpads/{session_id}.md -- write items to it
        # using the Write tool or update_scratchpad(content=...)

        # After completing items (write updated content with [x] checkboxes):
        update_scratchpad(path, content=open(path).read().replace("- [ ] Phase 0", "- [x] Phase 0"))

        # When all items are done:
        close_scratchpad(path, status="DONE")
"""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from helpers.errors import ErrorCode, ScriptError, log_warning
from helpers.session_utils import SCRATCHPADS_DIR

SCRATCHPAD_REGISTRY_DIR: Path = SCRATCHPADS_DIR / ".registry"
_MIN_SESSION_ID_LEN: int = 8


def _is_valid_session_id(sid: str) -> bool:
    """Return True if *sid* looks like a real per-session identifier."""
    if not sid:
        return False
    sid = sid.strip()
    if len(sid) < _MIN_SESSION_ID_LEN:
        return False
    if "-" in sid or "_" in sid:
        return True
    if len(sid) >= 16 and sid.isalnum():
        return True
    return False


def registered_scratchpad_path(
    session_id: str,
    workspace_root: Path | None = None,
) -> Path | None:
    """Return the registered scratchpad path for *session_id*, or None."""
    reg_dir = (
        Path(workspace_root) / ".claude" / "hooks" / "scratchpads" / ".registry"
        if workspace_root is not None
        else SCRATCHPAD_REGISTRY_DIR
    )
    try:
        reg_path = reg_dir / f"{session_id}.json"
        if reg_path.exists():
            entry = json.loads(reg_path.read_text(encoding="utf-8-sig"))
            sp = entry.get("scratchpad_path")
            if sp:
                p = Path(sp)
                if p.exists():
                    return p
    except (OSError, json.JSONDecodeError):
        pass
    return None

__all__ = [
    "create_scratchpad",
    "update_scratchpad",
    "close_scratchpad",
    "resolve_session_id_for_scratchpad",
    "registered_scratchpad_path",
    "SCRATCHPADS_DIR",
]

_REGISTRY_DIR = SCRATCHPAD_REGISTRY_DIR

_CHECKBOX_RE = re.compile(r"^\s*-\s*\[([ xX])\]\s*(.+)", re.MULTILINE)
_STATUS_RE = re.compile(
    r"(?:^##\s*Status\s*\n\s*(\S+))|(?:^Status:\s*(\S+))",
    re.MULTILINE,
)


def resolve_session_id_for_scratchpad() -> str | None:
    """Resolve the current session ID for scratchpad correlation.

    Resolution priority:
      1. ``AGENT_SESSION_ID`` env var (set by sessionStart hook on Cursor
         via the ``env`` output field, or on Claude Code via
         ``$CLAUDE_ENV_FILE``).
      2. ``None`` if the env var is unavailable -- the caller must handle
         this by passing ``session_id`` explicitly from the injected
         context header, or by passing ``skip_grind=True``.

    The previous ``work/.session_id`` singleton-file fallback was removed
    because it is a shared mutable singleton that the most-recently-started
    session overwrites, causing cross-session scratchpad hijack when a
    session that lost its env var fell back to the file. On Cursor the env
    var is not reliably propagated to the agent's Shell tool, so callers
    MUST pass ``session_id`` explicitly from the context header (the
    ``grind-loop-protocol.mdc`` always-applied rule mandates this).

    Returns the session ID string, or ``None`` if it cannot be determined
    from the env var.
    """
    sid, _source = _resolve_session_id_with_source()
    return sid


def _resolve_session_id_with_source() -> tuple[str | None, str | None]:
    """Resolve the session ID and report which source it came from.

    Returns ``(session_id, source)`` where source is one of:
      - ``"env"``  -- AGENT_SESSION_ID env var
      - ``None``   -- env var unavailable; caller must pass session_id
        explicitly or use skip_grind

    The ``session_id_source`` is recorded in the scratchpad registry so
    the grind hook can surface, in its multi-workflow collision diagnostic,
    which workflow resolved the session ID via the env var.
    """
    sid = os.environ.get("AGENT_SESSION_ID")
    if sid and sid.strip():
        return sid.strip(), "env"
    return None, None


def _registry_path(
    session_id: str,
    workflow_id: str | None = None,
    *,
    registry_dir: Path | None = None,
) -> Path:
    """Return the registry file path for *session_id* (and optional *workflow_id*).

    When *workflow_id* is provided, the registry key includes the workflow
    suffix to support concurrent workflows in the same session.
    """
    eff_dir = registry_dir if registry_dir is not None else _REGISTRY_DIR
    if workflow_id:
        return eff_dir / f"{session_id}_{workflow_id}.json"
    return eff_dir / f"{session_id}.json"


def _register_scratchpad(
    session_id: str,
    scratchpad_path: Path,
    workflow_id: str | None = None,
    session_id_source: str | None = None,
    *,
    registry_dir: Path | None = None,
    run_dir: str | Path | None = None,
) -> None:
    """Register the scratchpad path for *session_id* in the registry.

    The registry is a directory of JSON files keyed by session ID (with
    optional workflow suffix). The stop hook reads the registry to find
    the scratchpad path, decoupling the scratchpad filename from the
    session ID.

    ``session_id_source`` records how the session ID was resolved
    (``"explicit"``, ``"env"``, or ``"skip_grind"``). The grind hook
    uses this in its multi-workflow collision diagnostic to surface
    which workflow resolved the session ID via the env var. (The
    previous ``"singleton_fallback"`` source was removed when the
    ``work/.session_id`` singleton file was removed.)

    Uses write-to-temp-then-rename for atomicity (same pattern as
    ``helpers.cache``). If the registry write fails, the scratchpad is
    still created; the stop hook falls back to the ``{session_id}.md``
    lookup.
    """
    eff_dir = registry_dir if registry_dir is not None else _REGISTRY_DIR
    try:
        eff_dir.mkdir(parents=True, exist_ok=True)
        entry: dict[str, object] = {
            "session_id": session_id,
            "workflow_id": workflow_id,
            "session_id_source": session_id_source,
            "scratchpad_path": str(scratchpad_path),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "last_updated": datetime.now(timezone.utc).isoformat(),
        }
        if run_dir is not None:
            entry["run_dir"] = str(run_dir)
        reg_path = _registry_path(session_id, workflow_id, registry_dir=eff_dir)
        tmp_path = reg_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(entry, indent=2), encoding="utf-8")
        os.replace(str(tmp_path), str(reg_path))
    except OSError as exc:
        log_warning(
            f"Failed to register scratchpad in registry: {exc}",
            ErrorCode.UNKNOWN,
        )


def _update_registry(
    session_id: str,
    workflow_id: str | None = None,
    *,
    registry_dir: Path | None = None,
    **fields,
) -> None:
    """Update fields in the registry entry for *session_id* (and optional *workflow_id*)."""
    eff_dir = registry_dir if registry_dir is not None else _REGISTRY_DIR
    try:
        reg_path = _registry_path(session_id, workflow_id, registry_dir=eff_dir)
        if reg_path.exists():
            entry = json.loads(reg_path.read_text(encoding="utf-8-sig"))
        else:
            entry = {"session_id": session_id}
        entry.update(fields)
        entry["last_updated"] = datetime.now(timezone.utc).isoformat()
        eff_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = reg_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(entry, indent=2), encoding="utf-8")
        os.replace(str(tmp_path), str(reg_path))
    except (OSError, json.JSONDecodeError):
        pass


def create_scratchpad(
    description: str,
    *,
    session_id: str | None = None,
    skip_grind: bool = False,
    workflow_id: str | None = None,
    workspace_root: Path | None = None,
    run_dir: str | Path | None = None,
) -> Path:
    """Create a grind-loop scratchpad for the current session.

    Parameters
    ----------
    description:
        Short task description for the ``# Task:`` header.
    session_id:
        Explicit session ID override. If not provided, resolves from
        the ``AGENT_SESSION_ID`` env var. On Cursor the env var is not
        reliably propagated to the agent's Shell tool, so callers MUST
        pass ``session_id`` explicitly from the injected context header
        (``### Session`` section). The resolved value is validated with
        ``_is_valid_session_id``; placeholder literals and degenerate
        values raise ``ScriptError``.
    skip_grind:
        If True, create the scratchpad without requiring a session ID.
        The grind loop will NOT fire for this scratchpad. Use this only
        when the grind loop is intentionally not needed.
    workflow_id:
        Optional workflow identifier to distinguish concurrent workflows
        sharing the same session ID (e.g., two scan types running in
        parallel). When provided, the scratchpad filename becomes
        ``{session_id}_{workflow_id}.md`` and the registry key becomes
        ``{session_id}_{workflow_id}.json``.

        When NOT provided, a workflow_id is auto-generated from the
        description (sanitized to lowercase alphanumeric + underscores)
        plus a short UUID suffix. This ensures every scratchpad
        registers at the suffixed path, preventing the unsuffixed
        registry entry (``{session_id}.json``) from shadowing concurrent
        workflow entries in the stop hook's resolution order.

    Returns
    -------
    Path
        The path to the created scratchpad file.

    Raises
    ------
    ScriptError
        If the session ID cannot be determined and ``skip_grind`` is
        False. The error message explains the grind loop will not fire.
    """
    eff_scratchpads_dir = (
        Path(workspace_root) / ".claude" / "hooks" / "scratchpads"
        if workspace_root is not None
        else SCRATCHPADS_DIR
    )
    eff_registry_dir = (
        eff_scratchpads_dir / ".registry"
        if workspace_root is not None
        else _REGISTRY_DIR
    )
    eff_scratchpads_dir.mkdir(parents=True, exist_ok=True)

    session_id_source: str | None = None
    if session_id is not None:
        session_id_source = "explicit"
    else:
        session_id, session_id_source = _resolve_session_id_with_source()

    if not session_id:
        if skip_grind:
            session_id = f"NO_GRIND_{uuid.uuid4().hex[:8]}"
            session_id_source = "skip_grind"
            log_warning(
                "Scratchpad created without session ID; grind loop will not fire "
                "(skip_grind=True)",
                ErrorCode.NO_DATA,
            )
        else:
            raise ScriptError(
                "Cannot determine session ID for scratchpad. The grind loop "
                "stop hook will not find this scratchpad. Set AGENT_SESSION_ID "
                "env var, verify the sessionStart hook ran, pass session_id "
                "explicitly from the injected context header, or pass "
                "skip_grind=True if the grind loop is not needed.",
                ErrorCode.NO_DATA,
            )

    if (
        "/" in session_id
        or "\\" in session_id
        or ".." in session_id
        or ":" in session_id
        or "\x00" in session_id
    ):
        raise ScriptError(
            f"Invalid session_id {session_id!r}: contains unsafe path characters.",
            ErrorCode.INVALID_ARGS,
        )

    # Structural fail-fast: validate the resolved session_id (explicit, env,
    # or skip_grind) so placeholder literals (e.g. an unsubstituted "<SID>"
    # from a scanner command snippet) and degenerate values raise
    # ScriptError instead of silently creating a bogus-keyed scratchpad that
    # the grind loop would never find. The skip_grind path generates
    # NO_GRIND_<8hex> (19 chars, has "_") which passes validation.
    if not _is_valid_session_id(session_id):
        raise ScriptError(
            f"Invalid session_id {session_id!r}: too short or missing "
            f"separator to be unique across concurrent sessions. This "
            f"looks like an unsubstituted placeholder or a degenerate "
            f"value. Pass the real Session ID from the injected context "
            f"header (### Session section).",
            ErrorCode.INVALID_ARGS,
        )

    if not workflow_id and run_dir is not None:
        cand_wf = Path(str(run_dir).strip()).name
        if cand_wf and cand_wf not in {".", ".."}:
            workflow_id = cand_wf

    # Auto-generate workflow_id when not provided. This ensures every
    # scratchpad registers at the suffixed path ({session_id}_{workflow_id}.json),
    # preventing the unsuffixed entry from shadowing concurrent workflow
    # entries in the stop hook's resolution order.
    #
    # The workflow_id is derived from the description (sanitized to
    # lowercase alphanumeric + underscores, truncated to 40 chars) plus
    # a 8-char UUID suffix for uniqueness. This is deterministic in
    # structure (sanitization rules are fixed) and unique per call
    # (UUID suffix).
    if not workflow_id:
        sanitized = re.sub(r"[^a-zA-Z0-9]+", "_", description).strip("_").lower()[:40]
        if not sanitized:
            sanitized = "task"
        workflow_id = f"{sanitized}_{uuid.uuid4().hex[:8]}"

    if (
        "/" in workflow_id
        or "\\" in workflow_id
        or ".." in workflow_id
        or ":" in workflow_id
        or "\x00" in workflow_id
    ):
        raise ScriptError(
            f"Invalid workflow_id {workflow_id!r}: contains unsafe path characters.",
            ErrorCode.INVALID_ARGS,
        )

    path = eff_scratchpads_dir / f"{session_id}_{workflow_id}.md"

    content = (
        f"# Task: {description}\n"
        f"\n"
        f"## Items\n"
        f"- [ ] (add items here)\n"
        f"\n"
        f"## Status\n"
        f"IN_PROGRESS\n"
    )
    path.write_text(content, encoding="utf-8")

    _register_scratchpad(
        session_id,
        path,
        workflow_id=workflow_id,
        session_id_source=session_id_source,
        registry_dir=eff_registry_dir,
        run_dir=run_dir,
    )

    return path


def update_scratchpad(
    path: Path,
    *,
    content: str | None = None,
    status: str | None = None,
    session_id: str | None = None,
    workflow_id: str | None = None,
    workspace_root: Path | None = None,
) -> None:
    """Update a scratchpad file.

    If *content* is provided, it replaces the entire file content.
    If *status* is provided, the ``## Status`` section is updated.

    The registry's ``last_updated`` timestamp is refreshed.
    """
    if content is not None:
        path.write_text(content, encoding="utf-8")
    elif status is not None:
        existing = path.read_text(encoding="utf-8-sig") if path.exists() else ""
        if "## Status" in existing:
            updated = _STATUS_RE.sub(
                lambda m: f"## Status\n{status}" if m.group(1) else f"Status: {status}",
                existing,
            )
        else:
            updated = existing + f"\n## Status\n{status}\n"
        path.write_text(updated, encoding="utf-8")

    if session_id:
        eff_reg = (
            Path(workspace_root) / ".claude" / "hooks" / "scratchpads" / ".registry"
            if workspace_root is not None
            else (
                path.parent / ".registry"
                if (path.parent / ".registry").is_dir()
                else _REGISTRY_DIR
            )
        )
        _update_registry(
            session_id,
            workflow_id=workflow_id,
            registry_dir=eff_reg,
            last_updated=datetime.now(timezone.utc).isoformat(),
        )


def close_scratchpad(
    path: Path,
    *,
    status: str = "DONE",
    session_id: str | None = None,
    workflow_id: str | None = None,
    workspace_root: Path | None = None,
) -> None:
    """Mark a scratchpad as complete (DONE) or blocked (BLOCKED).

    Updates the ``## Status`` section and refreshes the registry.
    The scratchpad file is NOT deleted -- the stop hook deletes it
    when it sees ``DONE`` or ``COMPLETE``.
    """
    update_scratchpad(
        path,
        status=status,
        session_id=session_id,
        workflow_id=workflow_id,
        workspace_root=workspace_root,
    )


def parse_scratchpad(content: str) -> tuple[list[str], list[str], str]:
    """Parse a scratchpad into (completed, pending, status).

    This is a convenience function for agents that need to read and
    update a scratchpad programmatically.
    """
    completed: list[str] = []
    pending: list[str] = []

    for match in _CHECKBOX_RE.finditer(content):
        check = match.group(1).strip().lower()
        text = match.group(2).strip()
        if check == "x":
            completed.append(text)
        else:
            pending.append(text)

    status = "UNKNOWN"
    status_match = _STATUS_RE.search(content)
    if status_match:
        status = (status_match.group(1) or status_match.group(2) or "UNKNOWN").upper()

    return completed, pending, status
