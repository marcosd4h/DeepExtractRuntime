#!/usr/bin/env python3
"""Orchestrate Claude/Cursor hooks.json under oh-my-pi (omp).

omp does not execute ``.claude/hooks.json``. Its native hook discovery looks
for TypeScript HookAPI modules under ``.omp/hooks/pre|post`` (and shell
hooks under ``.claude/hooks/pre|post`` keyed by tool name). DeepExtract
lifecycle hooks are Python scripts declared in ``hooks.json`` with a
Claude Code / Cursor stdin/stdout JSON contract.

This module is the structural bridge:

1. Resolve runtime layout via ``<cur>/.omp/.deepextract_runtime.json``,
   ``DEEPEXTRACT_RUNTIME_DIR``, ``<cur>/.claude/hooks.json``, or
   ``<cur>/hooks.json``.
2. Load ``hooks.json`` (and optionally ``.cursor/hooks.json``).
3. Map omp events -> Claude event names.
4. Map omp tool names -> Claude/Cursor matcher names (Write/Shell/...).
5. Run matching hook commands with the Claude stdin/stdout contract.
6. Aggregate permission / additionalContext / stop decisions for the TS
   extension (``.omp/extensions/claude-hooks-bridge.ts``) to apply.

Additive only: Cursor and Claude Code keep using hooks.json directly.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_HELPERS_DIR = Path(__file__).resolve().parent
_AGENT_DIR = _HELPERS_DIR.parent
_WORKSPACE_ROOT = _AGENT_DIR.parent
RUNTIME_MANIFEST_REL = Path(".omp") / ".deepextract_runtime.json"

# ---------------------------------------------------------------------------
# Event + tool name mapping (structural, not heuristic)
# ---------------------------------------------------------------------------

# omp ExtensionAPI event -> Claude hooks.json event key
OMP_TO_CLAUDE_EVENT: dict[str, str] = {
    "session_start": "sessionStart",
    "tool_call": "preToolUse",
    "tool_result": "postToolUse",
    "session_stop": "stop",
    "session_shutdown": "sessionEnd",
    "subagent_stop": "subagentStop",
    # beforeShellExecution is not a separate omp event; bash tool_call
    # also drives hooks listed under beforeShellExecution (command matcher).
}

# Claude event that additionally runs when omp fires tool_call for bash
BASH_SIDE_EVENT = "beforeShellExecution"

# omp built-in tool name -> Claude/Cursor matcher names that should match
OMP_TOOL_TO_CLAUDE_MATCHERS: dict[str, tuple[str, ...]] = {
    "bash": ("Shell", "Bash", "bash"),
    "write": ("Write", "write"),
    "edit": ("Edit", "StrReplace", "edit"),
    "read": ("Read", "read"),
    "grep": ("Grep", "grep"),
    "glob": ("Glob", "glob"),
}

STATUS_DIR_NAME = Path("work") / ".session_state"
STATUS_FILE_NAME = "omp_hooks_bridge_status.json"
STATUS_DIR = _WORKSPACE_ROOT / "work" / ".session_state"
STATUS_FILE = STATUS_DIR / STATUS_FILE_NAME


@dataclass(frozen=True)
class RuntimeLayout:
    """Project root plus the runtime directory that contains hooks.

    ``project_root`` is the DeepExtract output root (extraction workspace, or
    parent of ``.claude`` when installed). ``agent_dir`` is the runtime tree
    (``.claude`` when installed, or the standalone runtime repository).
    """

    project_root: Path
    agent_dir: Path

    @property
    def hooks_json(self) -> Path:
        installed = self.project_root / ".claude" / "hooks.json"
        if installed.is_file():
            return installed
        return self.agent_dir / "hooks.json"


def _manifest_layout_at(cur: Path) -> RuntimeLayout | None:
    """Return a layout from ``<cur>/.omp/.deepextract_runtime.json`` if valid."""
    manifest_path = cur / RUNTIME_MANIFEST_REL
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(manifest, dict):
        return None
    agent_raw = manifest.get("agent_dir")
    if not isinstance(agent_raw, str) or not agent_raw.strip():
        return None
    proj_raw = manifest.get("project_root")
    proj = (
        Path(proj_raw).expanduser().resolve()
        if isinstance(proj_raw, str) and proj_raw.strip()
        else cur.resolve()
    )
    return RuntimeLayout(
        project_root=proj,
        agent_dir=Path(agent_raw).expanduser().resolve(),
    )


def _hooks_layout_at(cur: Path) -> RuntimeLayout | None:
    """Return a layout if *cur* contains ``.claude/hooks.json`` or ``hooks.json``."""
    claude = cur / ".claude"
    if (claude / "hooks.json").is_file():
        return RuntimeLayout(project_root=cur, agent_dir=claude)
    if (cur / "hooks.json").is_file():
        if (cur / "helpers").is_dir():
            proj = cur.parent if cur.parent != cur else cur
            return RuntimeLayout(project_root=proj, agent_dir=cur)
        return RuntimeLayout(project_root=cur, agent_dir=cur)
    return None


def resolve_runtime_layout(start: Path | None = None) -> RuntimeLayout:
    """Locate the project root and runtime directory from *start*.

    Resolution priority:
    1. ``<cur>/.omp/.deepextract_runtime.json`` walking upward from *start*.
    2. ``DEEPEXTRACT_RUNTIME_DIR`` environment variable.
    3. ``<cur>/.claude/hooks.json`` walking upward from *start*.
    4. ``<cur>/hooks.json`` walking upward from *start*.
    5. Detached-workspace fallback (``project_root=start``, ``agent_dir=_AGENT_DIR``)
       or ``RuntimeLayout(project_root=_WORKSPACE_ROOT, agent_dir=_AGENT_DIR)``.
    """
    target = Path(start).expanduser().resolve() if start is not None else None

    # 1. Check <cur>/.omp/.deepextract_runtime.json FIRST.
    if target is not None:
        cur = target
        while True:
            found = _manifest_layout_at(cur)
            if found is not None:
                return found
            if cur == cur.parent:
                break
            cur = cur.parent

    # 2. Check DEEPEXTRACT_RUNTIME_DIR environment variable.
    env_rt = (os.environ.get("DEEPEXTRACT_RUNTIME_DIR") or "").strip()
    if env_rt:
        rt_dir = Path(env_rt).expanduser().resolve()
        if target is not None and target != rt_dir:
            # Preserve installed .claude/hooks.json fixtures inside target when present,
            # unless target is a detached workspace without local hooks.json.
            if (target / ".claude" / "hooks.json").is_file():
                return RuntimeLayout(project_root=target, agent_dir=target / ".claude")
            return RuntimeLayout(project_root=target, agent_dir=rt_dir)
        proj = rt_dir.parent if rt_dir.parent != rt_dir else rt_dir
        return RuntimeLayout(project_root=proj, agent_dir=rt_dir)

    # 3 & 4. Check <cur>/.claude/hooks.json then <cur>/hooks.json.
    if target is not None:
        cur = target
        while True:
            found = _hooks_layout_at(cur)
            if found is not None:
                return found
            if cur == cur.parent:
                break
            cur = cur.parent
        return RuntimeLayout(project_root=target, agent_dir=_AGENT_DIR)

    found_self = _hooks_layout_at(_AGENT_DIR)
    if found_self is not None:
        return found_self
    return RuntimeLayout(project_root=_WORKSPACE_ROOT, agent_dir=_AGENT_DIR)


def _quote_cmd_arg(arg: str) -> str:
    """Quote one argv word for the platform shell (shell=True execution).

    Hook commands run through cmd.exe on Windows, which rejects POSIX
    single-quoted program paths, so quoting must match the platform:
    stdlib list2cmdline on Windows, shlex.quote on POSIX. Words without
    whitespace or shell metacharacters stay bare so existing consumers
    that whitespace-split the bound command keep working.
    """
    if not arg or not any(c in arg for c in " \t\n\r\"'&|<>()^%!"):
        return arg
    if os.name == "nt":
        return subprocess.list2cmdline([arg])
    return shlex.quote(arg)


_INTERPRETER_NAMES = {"python", "python3", "py"}
_CLAUDE_MARKERS = (".claude/", ".claude\\")


def _leading_token(command: str) -> tuple[str, str]:
    """Split the first shell word from the remainder. Quotes stay on the word."""
    stripped = command.lstrip()
    if not stripped:
        return "", ""
    if stripped[0] in "\"'":
        quote = stripped[0]
        end = stripped.find(quote, 1)
        if end > 1:
            return stripped[1:end], stripped[end + 1:].lstrip()
    token, _, rest = stripped.partition(" ")
    return token, rest


def _is_python_interpreter(token: str) -> bool:
    name = token.replace("\\", "/").rstrip("/").split("/")[-1]
    if name.lower().endswith(".exe"):
        name = name[:-4]
    return name.lower() in _INTERPRETER_NAMES


def bind_hook_command(command: str, agent_dir: Path) -> str:
    """Rewrite a hook command onto this runtime's interpreter and tree.

    A leading python, python3, or py token (optional .exe, either slash)
    becomes the interpreter executing the bridge. An installed
    ``.claude/`` or ``.claude\\`` script path is rewritten to ``agent_dir``
    when that file exists. A missing script keeps its original path.
    Commands whose first token is not a Python interpreter are unchanged
    when they also lack a runtime script marker.
    """
    token, rest = _leading_token(command)
    prefix = _quote_cmd_arg(sys.executable) if _is_python_interpreter(token) else token
    marker_at = -1
    marker = ""
    for candidate in _CLAUDE_MARKERS:
        found = command.find(candidate)
        if found >= 0 and (marker_at < 0 or found < marker_at):
            marker_at = found
            marker = candidate
    if marker_at < 0 or not marker:
        if prefix == token:
            return command
        return f"{prefix} {rest}" if rest else prefix
    tail = command[marker_at + len(marker):]
    if not tail:
        if prefix == token:
            return command
        return f"{prefix} {rest}" if rest else prefix
    script = tail.split()[0]
    suffix = tail[len(script):]
    target = agent_dir / script
    if not target.is_file():
        if prefix == token:
            return command
        return f"{prefix} {rest}" if rest else prefix
    quoted = _quote_cmd_arg(str(target))
    if prefix:
        return f"{prefix} {quoted}{suffix}"
    return f"{quoted}{suffix}"


@dataclass
class HookSpec:
    event: str
    command: str
    matcher: str | None = None
    timeout_ms: int = 5000
    fail_closed: bool = False
    loop_limit: int | None = None
    source: str = ""


@dataclass
class HookRunResult:
    command: str
    event: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    parsed: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class BridgeResult:
    event: str
    claude_event: str
    blocked: bool = False
    reason: str = ""
    additional_context: str = ""
    continue_session: bool = False
    env: dict[str, str] = field(default_factory=dict)
    runs: list[HookRunResult] = field(default_factory=list)
    matched: int = 0
    status_path: str = ""


def load_hooks_config(
    workspace: Path | None = None,
    *,
    include_cursor: bool = True,
) -> list[HookSpec]:
    """Load hook specs from .claude/hooks.json / agent hooks.json and optionally .cursor/hooks.json.

    Later duplicate (event, command, matcher) entries are skipped so Claude
    remains the primary source when both files list the same hook.
    """
    layout = resolve_runtime_layout(workspace)
    paths: list[Path] = []
    seen_paths: set[Path] = set()
    for candidate in (
        layout.project_root / ".claude" / "hooks.json",
        layout.agent_dir / "hooks.json",
    ):
        if candidate.is_file():
            resolved = candidate.resolve()
            if resolved not in seen_paths:
                seen_paths.add(resolved)
                paths.append(candidate)
    if include_cursor:
        cursor_hooks = layout.project_root / ".cursor" / "hooks.json"
        if cursor_hooks.is_file():
            paths.append(cursor_hooks)

    specs: list[HookSpec] = []
    seen: set[tuple[str, str, str]] = set()

    for path in paths:
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if not isinstance(hooks, dict):
            continue
        for event, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                command = entry.get("command")
                if not isinstance(command, str) or not command.strip():
                    continue
                matcher = entry.get("matcher")
                matcher_s = matcher if isinstance(matcher, str) else None
                key = (str(event), command.strip(), matcher_s or "")
                if key in seen:
                    continue
                seen.add(key)
                timeout = entry.get("timeout", 5000)
                try:
                    timeout_ms = int(timeout)
                except (TypeError, ValueError):
                    timeout_ms = 5000
                loop_limit = entry.get("loop_limit")
                try:
                    loop_limit_i = int(loop_limit) if loop_limit is not None else None
                except (TypeError, ValueError):
                    loop_limit_i = None
                specs.append(
                    HookSpec(
                        event=str(event),
                        command=command.strip(),
                        matcher=matcher_s,
                        timeout_ms=max(1, timeout_ms),
                        fail_closed=bool(entry.get("failClosed", False)),
                        loop_limit=loop_limit_i,
                        source=str(path),
                    )
                )
    return specs


def map_omp_event(omp_event: str) -> str | None:
    """Return the primary Claude hooks.json event for an omp event name."""
    return OMP_TO_CLAUDE_EVENT.get(omp_event)


def claude_matchers_for_omp_tool(omp_tool: str) -> tuple[str, ...]:
    """Return Claude/Cursor matcher names that apply to an omp tool.

    Only the declared ``OMP_TOOL_TO_CLAUDE_MATCHERS`` table is used. Unknown
    tools match solely on their exact omp name (no capitalization inference).
    """
    if omp_tool in OMP_TOOL_TO_CLAUDE_MATCHERS:
        return OMP_TOOL_TO_CLAUDE_MATCHERS[omp_tool]
    if not omp_tool:
        return ()
    return (omp_tool,)


def matcher_matches(
    matcher: str | None,
    *,
    tool_matchers: tuple[str, ...],
    haystack: str,
    allow_haystack_substring: bool = True,
) -> bool:
    """Return True if a hooks.json matcher selects this invocation.

    - No matcher -> matches all invocations for the event.
    - For tool events (``preToolUse``/``postToolUse``), matches exact/case-insensitive
      aliases or anchored ``re.fullmatch(matcher, alias, re.IGNORECASE)`` so ``"sh"``
      never falsely matches ``"bash"``/``"Shell"`` while pipe patterns like
      ``"Read|Grep"`` match cleanly.
    - For command/subagent events (``beforeShellExecution``, ``subagentStop``),
      also supports regex search on ``haystack``.
    """
    if matcher is None or matcher == "":
        return True
    if matcher in tool_matchers:
        return True
    lower_aliases = {a.lower() for a in tool_matchers}
    if matcher.lower() in lower_aliases:
        return True
    try:
        pat_full = re.compile(matcher, re.IGNORECASE)
        for alias in tool_matchers:
            if pat_full.fullmatch(alias) is not None:
                return True
        if allow_haystack_substring:
            return re.search(matcher, haystack) is not None
        return False
    except re.error:
        return False


def select_hooks(
    specs: list[HookSpec],
    *,
    claude_event: str,
    omp_tool: str | None = None,
    command_text: str = "",
) -> list[HookSpec]:
    """Select hook specs for a Claude event + optional tool/command context."""
    tool_matchers = claude_matchers_for_omp_tool(omp_tool) if omp_tool else ()
    haystack = command_text if command_text else (omp_tool or "")
    selected: list[HookSpec] = []
    for spec in specs:
        if spec.event != claude_event:
            continue
        if claude_event in ("preToolUse", "postToolUse"):
            if not matcher_matches(
                spec.matcher,
                tool_matchers=tool_matchers,
                haystack=haystack,
                allow_haystack_substring=False,
            ):
                continue
        elif claude_event == "beforeShellExecution":
            if not matcher_matches(
                spec.matcher,
                tool_matchers=tool_matchers or ("Shell", "Bash", "bash"),
                haystack=command_text or haystack,
                allow_haystack_substring=True,
            ):
                continue
        elif claude_event == "subagentStop":
            if not matcher_matches(
                spec.matcher,
                tool_matchers=(),
                haystack=haystack,
                allow_haystack_substring=True,
            ):
                continue
        selected.append(spec)
    return selected


def tool_output_text(tool_result: Any) -> str:
    """Return the string Cursor-shaped postToolUse hooks read as ``tool_output``.

    omp delivers tool results as content blocks; postToolUse hooks expect a
    single string and ignore a block list.
    """
    if isinstance(tool_result, str):
        return tool_result
    if isinstance(tool_result, list):
        parts: list[str] = []
        for item in tool_result:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        if parts:
            return "\n".join(parts)
    if tool_result is None:
        return ""
    try:
        return json.dumps(tool_result, ensure_ascii=False)
    except TypeError:
        return str(tool_result)


def build_claude_stdin(
    *,
    claude_event: str,
    session_id: str,
    cwd: str,
    omp_tool: str | None = None,
    tool_input: dict[str, Any] | None = None,
    tool_call_id: str | None = None,
    tool_result: Any = None,
    is_error: bool = False,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build Claude-compatible stdin JSON so detect_hook_platform -> claude_code."""
    claude_tool = None
    if omp_tool:
        aliases = claude_matchers_for_omp_tool(omp_tool)
        claude_tool = aliases[0] if aliases else omp_tool

    payload: dict[str, Any] = {
        "hook_event_name": claude_event,
        "session_id": session_id,
        "cwd": cwd,
        "workspace_roots": [cwd],
    }
    if claude_tool is not None:
        payload["tool_name"] = claude_tool
        payload["tool_input"] = tool_input or {}
    if tool_call_id is not None:
        payload["tool_use_id"] = tool_call_id
        payload["tool_call_id"] = tool_call_id
    if claude_event == "postToolUse":
        payload["tool_response"] = tool_result
        payload["tool_result"] = tool_result
        payload["tool_output"] = tool_output_text(tool_result)
        payload["is_error"] = bool(is_error)
    if claude_event == "beforeShellExecution":
        cmd = ""
        if isinstance(tool_input, dict):
            cmd = str(tool_input.get("command") or "")
        payload["command"] = cmd
        payload["tool_name"] = "Shell"
        payload["tool_input"] = tool_input or {"command": cmd}
    if extra:
        payload.update(extra)
    return payload


def _decode_subprocess_stream(value: bytes | str | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def _parse_hook_stdout(stdout: str) -> dict[str, Any]:
    text = (stdout or "").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    last_obj: dict[str, Any] | None = None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            last_obj = parsed
    return last_obj or {}


def run_hook_command(
    spec: HookSpec,
    stdin_payload: dict[str, Any],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    agent_dir: Path | None = None,
) -> HookRunResult:
    """Run one hook command with JSON on stdin; capture stdout/stderr."""
    command = bind_hook_command(spec.command, agent_dir) if agent_dir is not None else spec.command
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    if agent_dir is not None:
        run_env.setdefault("DEEPEXTRACT_RUNTIME_DIR", str(agent_dir))
    sid = stdin_payload.get("session_id")
    if isinstance(sid, str) and sid:
        run_env["AGENT_SESSION_ID"] = sid

    timeout_s = max(0.1, spec.timeout_ms / 1000.0)
    try:
        stdin_text = json.dumps(stdin_payload, ensure_ascii=False)
        if len(stdin_text) > 256_000:
            trimmed = dict(stdin_payload)
            for heavy in ("tool_result", "tool_response", "tool_output", "tool_input", "content"):
                val = trimmed.get(heavy)
                if isinstance(val, str) and len(val) > 64_000:
                    trimmed[heavy] = val[:64_000] + "\n/* truncated by omp_claude_hooks_bridge */"
                elif isinstance(val, list):
                    trimmed[heavy] = [{"type": "text", "text": "[truncated tool_result by bridge]"}]
            trimmed["_bridge_truncated"] = True
            stdin_text = json.dumps(trimmed, ensure_ascii=False)

        proc = subprocess.run(
            command,
            input=stdin_text,
            text=True,
            capture_output=True,
            cwd=str(cwd),
            env=run_env,
            timeout=timeout_s,
            shell=True,
            check=False,
            encoding="utf-8",
            errors="replace",
        )
        parsed = _parse_hook_stdout(proc.stdout)
        return HookRunResult(
            command=spec.command,
            event=spec.event,
            exit_code=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            timed_out=False,
            parsed=parsed,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = _decode_subprocess_stream(exc.stdout)
        stderr = _decode_subprocess_stream(exc.stderr)
        return HookRunResult(
            command=spec.command,
            event=spec.event,
            exit_code=-1,
            stdout=stdout,
            stderr=stderr,
            timed_out=True,
            parsed={},
            error=f"timeout after {spec.timeout_ms}ms",
        )
    except OSError as exc:
        return HookRunResult(
            command=spec.command,
            event=spec.event,
            exit_code=-1,
            stdout="",
            stderr=str(exc),
            error=f"OSError: {exc}",
        )


def _decision_blocks(parsed: dict[str, Any]) -> tuple[bool, str]:
    """Interpret Claude/Cursor hook stdout for allow/deny."""
    if not parsed:
        return False, ""

    permission = parsed.get("permission")
    if isinstance(permission, str):
        if permission.lower() in ("deny", "block", "ask"):
            msg = parsed.get("agent_message") or parsed.get("reason") or "blocked by hook"
            return True, str(msg)

    decision = parsed.get("decision")
    if decision in ("block", "deny"):
        return True, str(parsed.get("reason") or parsed.get("agent_message") or "blocked by hook")

    pd = parsed.get("permissionDecision")
    if pd in ("deny", "block"):
        return True, str(
            parsed.get("permissionDecisionReason")
            or parsed.get("agent_message")
            or parsed.get("reason")
            or "blocked by hook"
        )

    hso = parsed.get("hookSpecificOutput")
    if isinstance(hso, dict):
        if hso.get("permissionDecision") in ("deny", "block"):
            return True, str(
                hso.get("permissionDecisionReason")
                or hso.get("reason")
                or "blocked by hook"
            )

    return False, ""


def _extract_additional_context(parsed: dict[str, Any]) -> str:
    if not parsed:
        return ""
    if isinstance(parsed.get("additional_context"), str):
        return parsed["additional_context"]
    hso = parsed.get("hookSpecificOutput")
    if isinstance(hso, dict) and isinstance(hso.get("additionalContext"), str):
        return hso["additionalContext"]
    if isinstance(parsed.get("additionalContext"), str):
        return parsed["additionalContext"]
    return ""


def _extract_env(parsed: dict[str, Any]) -> dict[str, str]:
    env = parsed.get("env")
    if not isinstance(env, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in env.items():
        if isinstance(k, str) and isinstance(v, str):
            out[k] = v
    return out


def _extract_followup(parsed: dict[str, Any]) -> str:
    if isinstance(parsed.get("followup_message"), str) and parsed["followup_message"]:
        return parsed["followup_message"]
    if parsed.get("decision") == "block" and isinstance(parsed.get("reason"), str):
        return parsed["reason"]
    return ""


def aggregate_runs(
    *,
    omp_event: str,
    claude_event: str,
    specs: list[HookSpec],
    runs: list[HookRunResult],
) -> BridgeResult:
    """Aggregate hook run results into an omp-facing bridge decision."""
    result = BridgeResult(event=omp_event, claude_event=claude_event, matched=len(specs), runs=runs)
    contexts: list[str] = []
    followups: list[str] = []

    for spec, run in zip(specs, runs):
        # Claude Code convention: exit 2 = deny (reason on stderr).
        if run.exit_code == 2 and not run.timed_out:
            reason = (run.stderr or "").strip() or f"denied by hook exit 2: {spec.command}"
            try:
                err_lines = run.stderr.strip().splitlines()
                err_obj = json.loads(err_lines[-1]) if err_lines else None
                if isinstance(err_obj, dict):
                    reason = str(
                        err_obj.get("agent_message")
                        or err_obj.get("reason")
                        or err_obj.get("message")
                        or reason
                    )
            except (json.JSONDecodeError, IndexError):
                pass
            result.blocked = True
            result.reason = reason[:2000]
            break

        if run.timed_out or run.error or run.exit_code not in (0, None):
            if spec.fail_closed:
                result.blocked = True
                result.reason = (
                    run.error
                    or f"hook failed (exit {run.exit_code}): {spec.command}"
                )
                break
            continue

        blocked, reason = _decision_blocks(run.parsed)
        if blocked:
            result.blocked = True
            result.reason = reason
            if claude_event == "stop":
                decision = (run.parsed or {}).get("decision")
                hso = (run.parsed or {}).get("hookSpecificOutput")
                hso_decision = hso.get("decision") if isinstance(hso, dict) else None
                if decision in ("block", "deny") or hso_decision in ("block", "deny"):
                    result.continue_session = True
                    fu = _extract_followup(run.parsed) or reason
                    if fu and not result.additional_context:
                        result.additional_context = fu
            break

        ctx = _extract_additional_context(run.parsed)
        if ctx:
            contexts.append(ctx)
        result.env.update(_extract_env(run.parsed))
        fu = _extract_followup(run.parsed)
        if fu:
            followups.append(fu)

    if contexts:
        result.additional_context = "\n\n".join(contexts)
    if followups and claude_event == "subagentStop":
        extra = followups[-1]
        if extra and extra not in (result.additional_context or ""):
            result.additional_context = (
                f"{result.additional_context}\n\n{extra}".strip()
                if result.additional_context else extra
            )
    if followups and claude_event == "stop":
        result.continue_session = True
        if not result.reason:
            result.reason = followups[-1]
        if not result.additional_context:
            result.additional_context = followups[-1]
    return result


def write_status(result: BridgeResult, *, workspace: Path | None = None) -> Path:
    """Persist a detectable status artifact for smoke tests.

    Keeps a short ring buffer of recent events under ``recent`` so a later
    ``session_shutdown`` does not erase evidence of ``session_start`` /
    ``tool_call`` denies from the same omp turn.
    """
    root = workspace or _WORKSPACE_ROOT
    status_dir = root / "work" / ".session_state"
    status_dir.mkdir(parents=True, exist_ok=True)
    path = status_dir / "omp_hooks_bridge_status.json"
    entry = {
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "omp_event": result.event,
        "claude_event": result.claude_event,
        "matched": result.matched,
        "blocked": result.blocked,
        "reason": (result.reason or "")[:500],
        "additional_context_chars": len(result.additional_context or ""),
        "continue_session": result.continue_session,
        "runs": [
            {
                "command": r.command,
                "exit_code": r.exit_code,
                "timed_out": r.timed_out,
                "error": r.error,
                "stderr_chars": len(r.stderr or ""),
            }
            for r in result.runs
        ],
    }
    recent: list[dict[str, Any]] = []
    if path.is_file():
        try:
            prev = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(prev, dict):
                raw = prev.get("recent")
                if isinstance(raw, list):
                    recent = [x for x in raw if isinstance(x, dict)]
                elif prev.get("omp_event"):
                    recent = [
                        {
                            k: prev.get(k)
                            for k in (
                                "updated_at",
                                "omp_event",
                                "claude_event",
                                "matched",
                                "blocked",
                                "reason",
                                "additional_context_chars",
                                "continue_session",
                                "runs",
                            )
                        }
                    ]
        except (OSError, json.JSONDecodeError):
            recent = []
    recent.append(entry)
    recent = recent[-32:]
    payload = {**entry, "recent": recent}
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    result.status_path = str(path)
    return path


def run_bridge_event(
    omp_event: str,
    *,
    workspace: Path | None = None,
    session_id: str | None = None,
    omp_tool: str | None = None,
    tool_input: dict[str, Any] | None = None,
    tool_call_id: str | None = None,
    tool_result: Any = None,
    is_error: bool = False,
    include_cursor: bool = True,
    persist_status: bool = True,
    extra_stdin: dict[str, Any] | None = None,
) -> BridgeResult:
    """Run the full bridge for one omp event."""
    layout = resolve_runtime_layout(workspace)
    root = layout.project_root
    claude_event = map_omp_event(omp_event)
    if not claude_event:
        return BridgeResult(event=omp_event, claude_event="", matched=0)

    sid = session_id or os.environ.get("AGENT_SESSION_ID") or str(uuid.uuid4())
    specs_all = load_hooks_config(workspace or root, include_cursor=include_cursor)

    command_text = ""
    if isinstance(tool_input, dict):
        command_text = str(tool_input.get("command") or "")

    selected = select_hooks(
        specs_all,
        claude_event=claude_event,
        omp_tool=omp_tool,
        command_text=command_text,
    )

    side_specs: list[HookSpec] = []
    if omp_event == "tool_call" and omp_tool == "bash":
        side_specs = select_hooks(
            specs_all,
            claude_event=BASH_SIDE_EVENT,
            omp_tool=omp_tool,
            command_text=command_text,
        )

    runs: list[HookRunResult] = []
    ordered_specs: list[HookSpec] = []

    def _run_group(event_name: str, group: list[HookSpec]) -> None:
        for spec in group:
            stdin_payload = build_claude_stdin(
                claude_event=event_name,
                session_id=sid,
                cwd=str(root),
                omp_tool=omp_tool,
                tool_input=tool_input,
                tool_call_id=tool_call_id,
                tool_result=tool_result,
                is_error=is_error,
                extra=extra_stdin,
            )
            run = run_hook_command(
                spec, stdin_payload, cwd=root, agent_dir=layout.agent_dir
            )
            runs.append(run)
            ordered_specs.append(spec)

    _run_group(claude_event, selected)
    if side_specs:
        _run_group(BASH_SIDE_EVENT, side_specs)

    result = aggregate_runs(
        omp_event=omp_event,
        claude_event=claude_event,
        specs=ordered_specs,
        runs=runs,
    )
    result.matched = len(ordered_specs)
    if persist_status:
        write_status(result, workspace=root)
    return result


def result_to_dict(result: BridgeResult) -> dict[str, Any]:
    return {
        "event": result.event,
        "claude_event": result.claude_event,
        "blocked": result.blocked,
        "reason": result.reason,
        "additional_context": result.additional_context,
        "continue_session": result.continue_session,
        "env": result.env,
        "matched": result.matched,
        "status_path": result.status_path,
        "runs": [
            {
                "command": r.command,
                "event": r.event,
                "exit_code": r.exit_code,
                "timed_out": r.timed_out,
                "error": r.error,
                "parsed_keys": sorted(r.parsed.keys()) if r.parsed else [],
            }
            for r in result.runs
        ],
    }


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="omp <-> Claude hooks.json bridge")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_map = sub.add_parser("map-event", help="Map omp event to Claude event")
    p_map.add_argument("omp_event")

    p_tools = sub.add_parser("map-tool", help="Map omp tool to Claude matchers")
    p_tools.add_argument("omp_tool")

    p_load = sub.add_parser("load", help="List loaded hook specs")
    p_load.add_argument("--workspace", default=None)
    p_load.add_argument("--no-cursor", action="store_true")

    p_resolve = sub.add_parser(
        "resolve",
        help="Resolve which hooks would run for an event/tool (no execution)",
    )
    p_resolve.add_argument("--event", required=True)
    p_resolve.add_argument("--workspace", default=None)
    p_resolve.add_argument("--tool", default="")
    p_resolve.add_argument("--command", default="")
    p_resolve.add_argument("--no-cursor", action="store_true")

    p_run = sub.add_parser(
        "run",
        help="Run bridge for one omp event (JSON on stdin for tool context)",
    )
    p_run.add_argument("--event", required=True, help="omp event name")
    p_run.add_argument("--workspace", default=None)
    p_run.add_argument("--session-id", default="")
    p_run.add_argument("--tool", default="")
    p_run.add_argument("--tool-call-id", default="")
    p_run.add_argument("--no-cursor", action="store_true")
    p_run.add_argument("--no-status", action="store_true")

    args = parser.parse_args(argv)
    ws = Path(args.workspace) if getattr(args, "workspace", None) else None

    if args.cmd == "map-event":
        mapped = map_omp_event(args.omp_event)
        print(json.dumps({"omp_event": args.omp_event, "claude_event": mapped}))
        return 0

    if args.cmd == "map-tool":
        print(
            json.dumps(
                {
                    "omp_tool": args.omp_tool,
                    "claude_matchers": list(claude_matchers_for_omp_tool(args.omp_tool)),
                }
            )
        )
        return 0

    if args.cmd == "load":
        specs = load_hooks_config(ws, include_cursor=not args.no_cursor)
        print(
            json.dumps(
                [
                    {
                        "event": s.event,
                        "command": s.command,
                        "matcher": s.matcher,
                        "timeout_ms": s.timeout_ms,
                        "fail_closed": s.fail_closed,
                        "source": s.source,
                    }
                    for s in specs
                ],
                indent=2,
            )
        )
        return 0

    if args.cmd == "resolve":
        specs_all = load_hooks_config(ws, include_cursor=not args.no_cursor)
        claude_event = map_omp_event(args.event)
        selected = []
        if claude_event:
            selected = select_hooks(
                specs_all,
                claude_event=claude_event,
                omp_tool=args.tool or None,
                command_text=args.command,
            )
        if args.event == "tool_call" and args.tool == "bash":
            selected = list(selected) + select_hooks(
                specs_all,
                claude_event=BASH_SIDE_EVENT,
                omp_tool=args.tool,
                command_text=args.command,
            )
        print(
            json.dumps(
                {
                    "omp_event": args.event,
                    "claude_event": claude_event,
                    "matched": len(selected),
                    "any_fail_closed": any(s.fail_closed for s in selected),
                    "hooks": [
                        {
                            "event": s.event,
                            "command": s.command,
                            "matcher": s.matcher,
                            "fail_closed": s.fail_closed,
                        }
                        for s in selected
                    ],
                }
            )
        )
        return 0

    if args.cmd == "run":
        raw = sys.stdin.read().strip()
        body: dict[str, Any] = {}
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    body = parsed
            except json.JSONDecodeError:
                print(json.dumps({"error": "stdin must be JSON object"}), file=sys.stderr)
                return 2
        tool_input = body.get("tool_input")
        if not isinstance(tool_input, dict):
            tool_input = body.get("input") if isinstance(body.get("input"), dict) else {}
        result = run_bridge_event(
            args.event,
            workspace=ws,
            session_id=args.session_id or body.get("session_id") or None,
            omp_tool=args.tool or body.get("tool") or body.get("toolName") or None,
            tool_input=tool_input if isinstance(tool_input, dict) else {},
            tool_call_id=args.tool_call_id or body.get("tool_call_id") or body.get("toolCallId"),
            tool_result=body.get("tool_result") or body.get("tool_response"),
            is_error=bool(body.get("is_error") or body.get("isError")),
            include_cursor=not args.no_cursor,
            persist_status=not args.no_status,
            extra_stdin={
                k: v
                for k, v in body.items()
                if k
                not in {
                    "tool_input",
                    "input",
                    "tool",
                    "toolName",
                    "tool_call_id",
                    "toolCallId",
                    "tool_result",
                    "tool_response",
                    "is_error",
                    "isError",
                    "session_id",
                }
            },
        )
        print(json.dumps(result_to_dict(result)))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
