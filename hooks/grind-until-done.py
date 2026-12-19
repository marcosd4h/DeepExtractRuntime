#!/usr/bin/env python3
"""Hook: Stop -- Grind-until-done iterative task loop (session-scoped).

Reads a session-scoped scratchpad from .claude/hooks/scratchpads/{session_id}.md
for a task checklist.  If unchecked items remain and no DONE marker is present,
prevents the agent from stopping so it continues working.

Session ID resolution is platform-agnostic -- works with both Cursor
(conversation_id / AGENT_SESSION_ID env) and Claude Code (session_id).

Cross-platform: detects Cursor vs Claude Code and emits the correct
output format for each (see ``helpers.session_utils.emit_stop_output``).

Scratchpad format (written by the agent or a skill):
```
# Task: <description>

## Items
- [x] Item 1 -- completed
- [ ] Item 2 -- pending
- [ ] Item 3 -- pending

## Status
IN_PROGRESS
```

When all items are checked or Status is set to DONE, the hook stops
sending follow-ups and the agent loop ends normally.

Input  (stdin JSON):  event metadata from host stop hook
Output (stdout JSON): platform-dependent (see session_utils.emit_stop_output)
Exit 0 on success.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path

# ---------------------------------------------------------------------------
# Workspace root resolution
# ---------------------------------------------------------------------------
_SCRIPT_DIR = Path(__file__).resolve().parent
_AGENT_DIR = _SCRIPT_DIR.parent
_WORKSPACE_ROOT = _AGENT_DIR.parent
sys.path.insert(0, str(_AGENT_DIR))

from helpers.config import get_config_value  # noqa: E402
from helpers.session_utils import (  # noqa: E402
    resolve_session_id,
    sanitize_session_id,
    scratchpad_path as get_scratchpad_path,
    SCRATCHPADS_DIR,
    read_hook_input,
    detect_hook_platform,
    emit_stop_output,
    resolve_hook_workspace_and_agent,
)

_DEFAULT_SCRATCHPADS_DIR = SCRATCHPADS_DIR
_SCRATCHPADS_DIR = SCRATCHPADS_DIR

_TERMINAL_STATUSES = ("DONE", "COMPLETE", "FINISHED", "BLOCKED")

_DEFAULT_STALE_AGE_SECONDS = int(
    get_config_value("hooks.grind_scratchpad_stale_hours", 24)
) * 60 * 60


# ---------------------------------------------------------------------------
# Hook protocol helpers
# ---------------------------------------------------------------------------
def _read_hook_input() -> dict:
    """Read JSON from stdin (hook protocol).  Delegates to shared helper."""
    return read_hook_input()


def _stale_age_seconds() -> int:
    """Configurable stale-age threshold for scratchpad cleanup."""
    raw_hours = os.environ.get("GRIND_SCRATCHPAD_STALE_HOURS")
    if not raw_hours:
        return _DEFAULT_STALE_AGE_SECONDS
    try:
        hours = float(raw_hours)
        if hours <= 0:
            return _DEFAULT_STALE_AGE_SECONDS
        return int(hours * 60 * 60)
    except ValueError:
        return _DEFAULT_STALE_AGE_SECONDS


# ---------------------------------------------------------------------------
# Scratchpad parsing
# ---------------------------------------------------------------------------

# Matches: - [x] text  or  - [ ] text  (with optional leading whitespace)
_CHECKBOX_RE = re.compile(r"^\s*-\s*\[([ xX])\]\s*(.+)", re.MULTILINE)
# Status line: ## Status\n<STATUS>  or  Status: <STATUS>
_STATUS_RE = re.compile(
    r"(?:^##\s*Status\s*\n\s*(\S+))|(?:^Status:\s*(\S+))",
    re.MULTILINE,
)


def _strip_fenced_code_blocks(content: str) -> str:
    """Remove fenced-code block bodies before checkbox parsing."""
    lines: list[str] = []
    in_fence = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            lines.append(line)
    return "\n".join(lines)


def _validate_scratchpad_format(content: str) -> tuple[bool, list[str]]:
    """Validate scratchpad structure and return (is_valid, issues)."""
    issues: list[str] = []
    trimmed = content.strip()
    if not trimmed:
        issues.append("Scratchpad is empty.")
        return False, issues

    if "## Items" not in trimmed:
        issues.append("Missing '## Items' section.")
    if "## Status" not in trimmed and "Status:" not in trimmed:
        issues.append("Missing status section ('## Status' or 'Status:').")

    cleaned = _strip_fenced_code_blocks(trimmed)
    has_checkbox = bool(_CHECKBOX_RE.search(cleaned))
    cleaned_upper = cleaned.upper()
    has_done_marker = any(marker in cleaned_upper for marker in _TERMINAL_STATUSES)
    if not has_checkbox and not has_done_marker:
        issues.append("No checklist items or completion marker found.")

    return len(issues) == 0, issues


def _parse_scratchpad(content: str) -> tuple[list[str], list[str], str]:
    """Parse scratchpad into (completed, pending, status).

    Returns:
        completed: list of completed item descriptions
        pending:   list of pending item descriptions
        status:    status string (e.g., "IN_PROGRESS", "DONE", "BLOCKED")
    """
    cleaned = _strip_fenced_code_blocks(content)
    completed: list[str] = []
    pending: list[str] = []

    for match in _CHECKBOX_RE.finditer(cleaned):
        check = match.group(1).strip().lower()
        text = match.group(2).strip()
        if check == "x":
            completed.append(text)
        else:
            pending.append(text)

    # Extract status
    status = "UNKNOWN"
    status_match = _STATUS_RE.search(cleaned)
    if status_match:
        raw_status = status_match.group(1) or status_match.group(2) or "UNKNOWN"
        status = raw_status.rstrip(":.,;-").upper() or "UNKNOWN"

    # Check for terminal status markers only in the ## Status section to avoid
    # false positives from task descriptions mentioning "DONE" or "BLOCKED".
    if status not in _TERMINAL_STATUSES:
        in_status_section = False
        for line in cleaned.splitlines():
            stripped = line.strip()
            if stripped.startswith("## Status"):
                in_status_section = True
                continue
            if in_status_section and stripped.startswith("##"):
                break  # left the status section
            if in_status_section and stripped:
                upper_line = stripped.upper()
                first_token = upper_line.split()[0].rstrip(":.,;-")
                if upper_line in _TERMINAL_STATUSES:
                    status = upper_line
                    break
                if first_token in _TERMINAL_STATUSES:
                    status = first_token
                    break

    return completed, pending, status


# ---------------------------------------------------------------------------
# Scratchpad discovery
# ---------------------------------------------------------------------------
def _is_safe_scratchpad_path(
    path: Path,
    scratchpads_dir: Path | None = None,
) -> bool:
    """Verify *path* is safely contained directly within the scratchpads directory.

    Prevents path-traversal attacks where a malicious session ID like
    ``../../etc/passwd`` could escape the scratchpads sandbox.
    """
    target_dir = scratchpads_dir if scratchpads_dir is not None else _SCRATCHPADS_DIR
    try:
        resolved = path.resolve()
        scratchpads_resolved = target_dir.resolve()
        try:
            resolved.relative_to(scratchpads_resolved)
            return resolved.parent == scratchpads_resolved
        except ValueError:
            return False
    except OSError:
        return False


def _find_scratchpad(
    session_id: str,
    scratchpads_dir: Path | None = None,
) -> Path | None:
    """Locate the scratchpad for this session.

    Returns the Path to the scratchpad file, or None if no scratchpad exists.

    Resolution order:
      1. Session-specific scratchpad: ``{session_id}.md``
      2. Fallback to ``default.md`` when no session-specific file exists.
         This supports the grind-loop-protocol rule which says agents
         should fall back to ``default.md`` when the session ID is not
         available in context.

    All returned paths are validated to be inside the scratchpads
    directory to prevent path-traversal via crafted session IDs.
    """
    target_dir = scratchpads_dir if scratchpads_dir is not None else _SCRATCHPADS_DIR
    if target_dir.is_dir():
        if (
            isinstance(session_id, str)
            and session_id.strip()
            and "/" not in session_id
            and "\\" not in session_id
            and ".." not in session_id
            and ":" not in session_id
            and "\x00" not in session_id
        ):
            session_path = target_dir / f"{session_id}.md"
            if _is_safe_scratchpad_path(session_path, target_dir) and session_path.is_file():
                return session_path
        # Fallback to default.md for sessions without a specific scratchpad
        default_path = target_dir / "default.md"
        if default_path.is_file():
            return default_path

    return None


def _cleanup_stale(scratchpads_dir: Path | None = None) -> None:
    """Remove scratchpad files older than 24 hours (orphaned sessions).

    ``default.md`` is never cleaned up because it is an intentional
    shared fallback scratchpad, not an orphaned session artifact.
    """
    target_dir = scratchpads_dir if scratchpads_dir is not None else _SCRATCHPADS_DIR
    if not target_dir.is_dir():
        return

    now = time.time()
    max_age_seconds = _stale_age_seconds()
    try:
        for path in target_dir.iterdir():
            if path.name.startswith("."):
                continue
            if not path.name.endswith(".md"):
                continue
            # Never clean up default.md -- it is an intentional fallback
            if path.name == "default.md":
                continue
            try:
                age = now - path.stat().st_mtime
                if age > max_age_seconds:
                    path.unlink()
            except OSError:
                pass
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def _emit_and_exit(output: dict, cleanup_path: Path | None = None) -> None:
    """Write JSON output, optionally delete scratchpad, and exit cleanly."""
    if cleanup_path is not None:
        try:
            cleanup_path.unlink()
        except OSError:
            pass
    print(json.dumps(output))
    sys.exit(0)


def main() -> None:
    stdin_data = _read_hook_input()
    platform = detect_hook_platform(stdin_data)
    workspace_root, agent_dir = resolve_hook_workspace_and_agent(stdin_data, _AGENT_DIR)

    scratchpads_dir = (
        _SCRATCHPADS_DIR
        if _SCRATCHPADS_DIR != _DEFAULT_SCRATCHPADS_DIR
        else (agent_dir / "hooks" / "scratchpads")
    )

    session_id = resolve_session_id(stdin_data)
    safe_sid = sanitize_session_id(session_id)
    scratchpad_path = _find_scratchpad(safe_sid, scratchpads_dir)

    # Opportunistic stale cleanup (non-blocking, best-effort)
    _cleanup_stale(scratchpads_dir)

    output: dict = {}

    if scratchpad_path is None:
        _emit_and_exit(output)

    try:
        content = scratchpad_path.read_text(encoding="utf-8-sig")
    except OSError:
        _emit_and_exit(output)

    if not content.strip():
        _emit_and_exit(output)

    is_valid, validation_issues = _validate_scratchpad_format(content)
    completed, pending, status = _parse_scratchpad(content)

    if status in _TERMINAL_STATUSES:
        cleanup = None if status == "BLOCKED" else scratchpad_path
        _emit_and_exit(output, cleanup_path=cleanup)

    if not pending and completed:
        _emit_and_exit(output, cleanup_path=scratchpad_path)

    if not pending and not completed:
        upper = content.upper()
        if any(tok in upper for tok in ("DONE", "COMPLETE", "FINISHED")):
            _emit_and_exit(output, cleanup_path=scratchpad_path)
        _emit_and_exit(output)

    # --- Items remain -- send followup ---
    total = len(completed) + len(pending)
    progress = f"{len(completed)}/{total}"

    remaining_list = "\n".join(f"  - [ ] {item}" for item in pending[:10])
    if len(pending) > 10:
        remaining_list += f"\n  ... and {len(pending) - 10} more"

    try:
        rel_path = scratchpad_path.relative_to(workspace_root)
        display_path = str(rel_path).replace("\\", "/")
    except ValueError:
        display_path = str(scratchpad_path).replace("\\", "/")

    validation_note = ""
    if not is_valid and validation_issues:
        issue_lines = "\n".join(f"  - {issue}" for issue in validation_issues[:5])
        if len(validation_issues) > 5:
            issue_lines += f"\n  - ... and {len(validation_issues) - 5} more issue(s)"
        validation_note = (
            "\n\nScratchpad format warnings detected:\n"
            f"{issue_lines}\n"
            "Use the standard checklist format to keep the grind loop reliable."
        )

    followup = (
        f"Task scratchpad shows {progress} items completed.  "
        f"{len(pending)} item(s) remaining:\n"
        f"{remaining_list}\n\n"
        f"Continue working on the next pending item.  "
        f"Check off completed items in `{display_path}` "
        f"and set Status to DONE when all items are finished."
        f"{validation_note}"
    )

    output = emit_stop_output(followup, platform)
    print(json.dumps(output))
    sys.exit(0)


if __name__ == "__main__":
    main()
