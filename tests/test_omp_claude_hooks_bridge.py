"""Unit tests for helpers/omp_claude_hooks_bridge.py and helpers/omp_grind_live_proof_pad.py.

Covers:
- Event & tool mapping (OMP_TO_CLAUDE_EVENT, OMP_TOOL_TO_CLAUDE_MATCHERS, BASH_SIDE_EVENT).
- bind_hook_command Windows cmd.exe quoting and .claude/ -> agent_dir path rebinding.
- resolve_runtime_layout(start) in BOTH installed <project>/.claude/hooks.json mode AND
  standalone-detached mode via <project>/.omp/.deepextract_runtime.json.
- End-to-end execution of public hooks.json (session_start -> inject-module-context.py,
  session_stop -> grind-until-done.py with omp_grind_live_proof_pad.py,
  session_shutdown -> cleanup-workspace.py) against a synthetic detached workspace under
  tmp_path with module context injection and zero rogue .claude/ directories.
- Synthetic tmp_path hook configs covering preToolUse block/allow, beforeShellExecution
  command matcher, postToolUse additionalContext, and failClosed: true vs false on crashes
  and timeouts.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from helpers.deepextract_omp import write_runtime_manifest
from helpers.omp_claude_hooks_bridge import (
    BASH_SIDE_EVENT,
    OMP_TOOL_TO_CLAUDE_MATCHERS,
    OMP_TO_CLAUDE_EVENT,
    HookRunResult,
    HookSpec,
    _cli,
    _quote_cmd_arg,
    aggregate_runs,
    bind_hook_command,
    build_claude_stdin,
    claude_matchers_for_omp_tool,
    load_hooks_config,
    map_omp_event,
    matcher_matches,
    resolve_runtime_layout,
    run_bridge_event,
    select_hooks,
    tool_output_text,
)

_REAL_AGENT = Path(__file__).resolve().parents[1]


def _make_isolated_public_runtime(base: Path) -> Path:
    """Copy public hooks.json and hooks/*.py into an isolated tmp_path runtime tree.

    With PYTHONPATH pointing to _REAL_AGENT, hook scripts import shared helpers.*
    without duplicating helpers/, while _AGENT_DIR inside hooks/*.py resolves to
    this isolated tmp_path directory so zero scratchpads/cache/workspace files touch
    the live repository checkout.
    """
    agent = base / "isolated_runtime"
    (agent / "hooks").mkdir(parents=True, exist_ok=True)
    (agent / "helpers").mkdir(parents=True, exist_ok=True)
    shutil.copy2(_REAL_AGENT / "hooks.json", agent / "hooks.json")
    for py_file in (_REAL_AGENT / "hooks").glob("*.py"):
        shutil.copy2(py_file, agent / "hooks" / py_file.name)

    (agent / "rules").mkdir(parents=True, exist_ok=True)
    (agent / "rules" / "workspace-layout.md").write_text("# Workspace Layout\n", encoding="utf-8")
    for reg_dir in ("skills", "agents", "commands"):
        d = agent / reg_dir
        d.mkdir(parents=True, exist_ok=True)
        (d / "registry.json").write_text("{}\n", encoding="utf-8")
    return agent


def _populate_synthetic_detached_workspace(ws: Path) -> None:
    """Create a realistic synthetic extraction workspace with 1 module and 0 .claude/ dirs."""
    mod_dir = ws / "extracted_code" / "adhsvc_dll"
    mod_dir.mkdir(parents=True, exist_ok=True)
    file_info = {
        "module_name": "adhsvc.dll",
        "basic_file_info": {
            "file_name": "adhsvc.dll",
            "file_path": "C:\\Windows\\System32\\adhsvc.dll",
            "size_bytes": 131072,
            "md5_hash": "0123456789abcdef0123456789abcdef",
        },
        "pe_version_info": {
            "file_description": "Synthetic Address Service DLL",
            "product_name": "Windows",
            "company_name": "Microsoft Corporation",
            "file_version": "10.0.26100.1",
        },
        "function_summary": {
            "total_functions": 12,
            "class_methods": [{"class_name": "CAdhServer", "methods": ["Start", "Stop"]}],
            "standalone_functions": ["ServiceMain"],
        },
        "entry_points": [{"name": "ServiceMain"}],
        "exports": [{"function_name": "ServiceMain"}],
        "imports": [{"module_name": "KERNEL32.dll", "functions": [{"function_name": "CreateEventW"}]}],
    }
    (mod_dir / "file_info.json").write_text(json.dumps(file_info, indent=2), encoding="utf-8")

    dbs_dir = ws / "extracted_dbs"
    dbs_dir.mkdir(parents=True, exist_ok=True)
    db_path = dbs_dir / "adhsvc_dll_0123456789abcdef.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE schema_version (version INTEGER)")
    conn.execute("INSERT INTO schema_version VALUES (4)")
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# 1. Event/tool mapping & bind_hook_command
# ---------------------------------------------------------------------------


def test_event_and_tool_mapping_tables():
    assert OMP_TO_CLAUDE_EVENT == {
        "session_start": "sessionStart",
        "tool_call": "preToolUse",
        "tool_result": "postToolUse",
        "session_stop": "stop",
        "session_shutdown": "sessionEnd",
        "subagent_stop": "subagentStop",
    }
    assert BASH_SIDE_EVENT == "beforeShellExecution"
    assert map_omp_event("session_start") == "sessionStart"
    assert map_omp_event("tool_call") == "preToolUse"
    assert map_omp_event("tool_result") == "postToolUse"
    assert map_omp_event("session_stop") == "stop"
    assert map_omp_event("session_shutdown") == "sessionEnd"
    assert map_omp_event("subagent_stop") == "subagentStop"
    assert map_omp_event("nonexistent_event") is None

    assert OMP_TOOL_TO_CLAUDE_MATCHERS["bash"] == ("Shell", "Bash", "bash")
    assert OMP_TOOL_TO_CLAUDE_MATCHERS["write"] == ("Write", "write")
    assert OMP_TOOL_TO_CLAUDE_MATCHERS["edit"] == ("Edit", "StrReplace", "edit")
    assert OMP_TOOL_TO_CLAUDE_MATCHERS["read"] == ("Read", "read")
    assert OMP_TOOL_TO_CLAUDE_MATCHERS["grep"] == ("Grep", "grep")
    assert OMP_TOOL_TO_CLAUDE_MATCHERS["glob"] == ("Glob", "glob")

    assert claude_matchers_for_omp_tool("bash") == ("Shell", "Bash", "bash")
    # Unknown custom tools match exact name only (no capitalization guessing).
    assert claude_matchers_for_omp_tool("function-record") == ("function-record",)
    assert claude_matchers_for_omp_tool("") == ()


def test_matcher_selection_anchored_vs_command_regex():
    bash_aliases = claude_matchers_for_omp_tool("bash")
    # Anchored fullmatch on tool events prevents "sh" from matching "bash" / "Shell".
    assert matcher_matches("sh", tool_matchers=bash_aliases, haystack="echo 1", allow_haystack_substring=False) is False
    assert matcher_matches("Shell", tool_matchers=bash_aliases, haystack="echo 1", allow_haystack_substring=False) is True
    assert matcher_matches("Read|Shell", tool_matchers=bash_aliases, haystack="", allow_haystack_substring=False) is True
    assert matcher_matches("[unclosed", tool_matchers=bash_aliases, haystack="[unclosed", allow_haystack_substring=True) is False

    specs = [
        HookSpec(event="preToolUse", command="py a.py", matcher="Write"),
        HookSpec(event="preToolUse", command="py b.py", matcher="sh"),
        HookSpec(event="beforeShellExecution", command="py guard.py", matcher=r"rm\s+-rf"),
        HookSpec(event="subagentStop", command="py sub.py", matcher="triage-coordinator|re-analyst"),
    ]
    assert [s.command for s in select_hooks(specs, claude_event="preToolUse", omp_tool="write")] == ["py a.py"]
    assert select_hooks(specs, claude_event="preToolUse", omp_tool="bash") == []
    assert [
        s.command
        for s in select_hooks(specs, claude_event="beforeShellExecution", omp_tool="bash", command_text="rm -rf /tmp/x")
    ] == ["py guard.py"]
    assert select_hooks(specs, claude_event="beforeShellExecution", omp_tool="bash", command_text="dir") == []
    assert [
        s.command for s in select_hooks(specs, claude_event="subagentStop", command_text="re-analyst")
    ] == ["py sub.py"]


def test_bind_hook_command_quoting_and_claude_prefix_rewrite(tmp_path: Path):
    spaced_agent = tmp_path / "dir with spaces" / "runtime"
    hooks_dir = spaced_agent / "hooks"
    hooks_dir.mkdir(parents=True)
    probe_script = hooks_dir / "probe.py"
    probe_script.write_text(
        "import json, sys\n"
        "data = json.loads(sys.stdin.read() or '{}')\n"
        "print(json.dumps({'ok': True, 'event': data.get('hook_event_name')}))\n",
        encoding="utf-8",
    )

    assert _quote_cmd_arg("") == ""
    assert _quote_cmd_arg("C:/plain/script.py") == "C:/plain/script.py"
    quoted_spaced = _quote_cmd_arg(str(probe_script))
    if os.name == "nt":
        assert quoted_spaced.startswith('"') and quoted_spaced.endswith('"')
        assert "'" not in quoted_spaced

    # Forward-slash and backslash .claude markers + python/python3/py.exe variants.
    for raw_cmd in (
        "python .claude/hooks/probe.py --flag",
        "python3 .claude\\hooks\\probe.py --flag",
        '"C:/Program Files/Python314/python.exe" .claude/hooks/probe.py --flag',
    ):
        bound = bind_hook_command(raw_cmd, spaced_agent)
        assert ".claude/hooks" not in bound and ".claude\\hooks" not in bound
        assert "probe.py" in bound
        assert bound.endswith(" --flag")

    # Missing target script keeps original script path while still rebinding python token.
    missing_bound = bind_hook_command("python .claude/hooks/does_not_exist.py", spaced_agent)
    assert ".claude/hooks/does_not_exist.py" in missing_bound

    # Non-python command without .claude marker is untouched.
    assert bind_hook_command("echo hello world", spaced_agent) == "echo hello world"

    # Execute bound command through platform shell=True to verify Windows cmd.exe quoting.
    exec_bound = bind_hook_command("python .claude/hooks/probe.py", spaced_agent)
    proc = subprocess.run(
        exec_bound,
        input=json.dumps({"hook_event_name": "sessionStart"}),
        text=True,
        capture_output=True,
        cwd=str(tmp_path),
        shell=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == {"ok": True, "event": "sessionStart"}


# ---------------------------------------------------------------------------
# 2. resolve_runtime_layout in installed .claude vs standalone-detached .omp mode
# ---------------------------------------------------------------------------


def test_resolve_runtime_layout_installed_and_detached_manifest_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("DEEPEXTRACT_RUNTIME_DIR", raising=False)

    # Mode A: Installed <project>/.claude/hooks.json mode (including nested subdirectories).
    installed_proj = tmp_path / "installed_proj"
    installed_claude = installed_proj / ".claude"
    installed_claude.mkdir(parents=True)
    (installed_claude / "hooks.json").write_text(
        json.dumps({"version": 1, "hooks": {"sessionStart": [{"command": "python stub.py"}]}}),
        encoding="utf-8",
    )
    nested_code = installed_proj / "extracted_code" / "foo_dll"
    nested_code.mkdir(parents=True)

    layout_installed = resolve_runtime_layout(nested_code)
    assert layout_installed.project_root == installed_proj.resolve()
    assert layout_installed.agent_dir == installed_claude.resolve()
    assert layout_installed.hooks_json == (installed_claude / "hooks.json").resolve()
    specs_installed = load_hooks_config(installed_proj, include_cursor=False)
    assert len(specs_installed) == 1
    assert specs_installed[0].command == "python stub.py"

    # Mode B: Standalone-detached mode via <project>/.omp/.deepextract_runtime.json.
    detached_agent = tmp_path / "standalone_runtime"
    (detached_agent / "helpers").mkdir(parents=True)
    (detached_agent / "hooks.json").write_text(
        json.dumps({"version": 1, "hooks": {"stop": [{"command": "python detached_stop.py"}]}}),
        encoding="utf-8",
    )
    detached_proj = tmp_path / "detached_extraction"
    detached_sub = detached_proj / "extracted_dbs"
    detached_sub.mkdir(parents=True)
    write_runtime_manifest(detached_proj, detached_agent, set())

    # Manifest takes highest priority even when DEEPEXTRACT_RUNTIME_DIR points elsewhere.
    other_rt = tmp_path / "other_rt"
    other_rt.mkdir()
    monkeypatch.setenv("DEEPEXTRACT_RUNTIME_DIR", str(other_rt))

    layout_detached = resolve_runtime_layout(detached_sub)
    assert layout_detached.project_root == detached_proj.resolve()
    assert layout_detached.agent_dir == detached_agent.resolve()
    assert layout_detached.hooks_json == (detached_agent / "hooks.json").resolve()
    assert not (detached_proj / ".claude").exists()

    specs_detached = load_hooks_config(detached_proj, include_cursor=False)
    assert len(specs_detached) == 1
    assert specs_detached[0].command == "python detached_stop.py"


# ---------------------------------------------------------------------------
# 3. Public hooks.json end-to-end against synthetic detached workspace
# ---------------------------------------------------------------------------


def test_public_hooks_lifecycle_on_detached_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    isolated_agent = _make_isolated_public_runtime(tmp_path)
    detached_ws = tmp_path / "detached_workspace"
    _populate_synthetic_detached_workspace(detached_ws)
    write_runtime_manifest(detached_ws, isolated_agent, set())

    # Allow isolated_agent/hooks/*.py to import helpers.* from _REAL_AGENT without touching _REAL_AGENT.
    existing_py = os.environ.get("PYTHONPATH", "")
    py_path = f"{_REAL_AGENT}{os.pathsep}{existing_py}" if existing_py else str(_REAL_AGENT)
    monkeypatch.setenv("PYTHONPATH", py_path)
    monkeypatch.delenv("DEEPEXTRACT_RUNTIME_DIR", raising=False)

    sid = "omp-detached-e2e-session-01"

    # Seed an old stale run inside isolated_agent/workspace so cleanup-workspace.py exercises deletion.
    stale_run = isolated_agent / "workspace" / "stale_run_20240101"
    stale_run.mkdir(parents=True)
    (stale_run / "manifest.json").write_text("{}\n", encoding="utf-8")
    old_ts = time.time() - (30 * 86400)
    os.utime(stale_run, (old_ts, old_ts))

    # Step 1: session_start -> hooks/inject-module-context.py
    start_res = run_bridge_event(
        "session_start",
        workspace=detached_ws,
        session_id=sid,
        include_cursor=False,
    )
    assert start_res.matched == 1
    assert start_res.blocked is False
    assert start_res.runs[0].exit_code == 0, start_res.runs[0].stderr
    assert "DeepExtractIDA Workspace Context" in start_res.additional_context
    assert "**1 extracted module(s)** | **1 analysis DB(s)**" in start_res.additional_context
    assert "`workspace-layout`" in start_res.additional_context
    assert sid in start_res.additional_context
    assert not (detached_ws / ".claude").exists()

    # Also verify minimal context_level emits the per-module listing ("adhsvc.dll: 12 functions").
    minimal_res = run_bridge_event(
        "session_start",
        workspace=detached_ws,
        session_id=sid,
        include_cursor=False,
        persist_status=False,
        extra_stdin={"context_level": "minimal"},
    )
    assert "`adhsvc.dll`: 12 functions, 1 exports" in minimal_res.additional_context
    assert not (detached_ws / ".claude").exists()

    # Step 2: Create grind scratchpad via omp_grind_live_proof_pad.py scoped to detached_ws
    pad_proc = subprocess.run(
        [
            sys.executable,
            str(_REAL_AGENT / "helpers" / "omp_grind_live_proof_pad.py"),
            "--session-id",
            sid,
            "--workspace",
            str(detached_ws),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert pad_proc.returncode == 0, pad_proc.stderr
    pad_info = json.loads(pad_proc.stdout)
    assert pad_info["ok"] is True
    assert pad_info["unchecked_items"] == 2
    pad_file = Path(pad_info["scratchpad_path"])
    assert pad_file == isolated_agent / "hooks" / "scratchpads" / f"{sid}.md"
    assert pad_file.is_file()
    assert not (detached_ws / ".claude").exists()

    # session_stop -> hooks/grind-until-done.py blocks stop and sets continue_session=True
    stop_pending = run_bridge_event(
        "session_stop",
        workspace=detached_ws,
        session_id=sid,
        include_cursor=False,
    )
    assert stop_pending.matched == 1
    assert stop_pending.blocked is True
    assert stop_pending.continue_session is True
    assert "0/2 items completed" in stop_pending.reason
    assert "Proof item A" in stop_pending.additional_context

    # Mark scratchpad DONE -> session_stop allows stop and cleans up session scratchpad
    pad_file.write_text(
        "# Task: omp grind live proof\n\n## Items\n- [x] Proof item A\n- [x] Proof item B\n\n## Status\nDONE\n",
        encoding="utf-8",
    )
    stop_done = run_bridge_event(
        "session_stop",
        workspace=detached_ws,
        session_id=sid,
        include_cursor=False,
    )
    assert stop_done.blocked is False
    assert stop_done.continue_session is False
    assert not pad_file.exists()

    # Step 3: session_shutdown -> hooks/cleanup-workspace.py
    shutdown_res = run_bridge_event(
        "session_shutdown",
        workspace=detached_ws,
        session_id=sid,
        include_cursor=False,
    )
    assert shutdown_res.matched == 1
    assert shutdown_res.blocked is False
    assert shutdown_res.runs[0].exit_code == 0, shutdown_res.runs[0].stderr
    assert not stale_run.exists(), "cleanup-workspace.py should remove 30-day-old run dir"
    assert Path(pad_info["run_dir"]).is_dir(), "fresh proof run dir must be preserved"

    # Verify status ring buffer persisted in detached_ws and zero rogue .claude/ dir created.
    status_file = detached_ws / "work" / ".session_state" / "omp_hooks_bridge_status.json"
    assert status_file.is_file()
    status_data = json.loads(status_file.read_text(encoding="utf-8"))
    recent_events = [entry["omp_event"] for entry in status_data["recent"]]
    assert ["session_start", "session_stop", "session_stop", "session_shutdown"] == recent_events
    assert not (detached_ws / ".claude").exists()


def test_grind_proof_pad_rejects_missing_or_unsafe_args(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from helpers.omp_grind_live_proof_pad import main as pad_main

    monkeypatch.delenv("AGENT_SESSION_ID", raising=False)
    assert pad_main([]) == 2
    assert pad_main(["--session-id", "../traversal", "--workspace", str(tmp_path)]) == 2
    assert pad_main(["--session-id", "valid-sid", "--workflow-id", "../escape", "--workspace", str(tmp_path)]) == 2


# ---------------------------------------------------------------------------
# 4. Synthetic tmp_path hook configs: preToolUse, beforeShellExecution,
#    postToolUse additionalContext, and failClosed: true vs false
# ---------------------------------------------------------------------------


def test_synthetic_hooks_pretooluse_beforeshell_and_posttooluse(tmp_path: Path):
    proj = tmp_path / "synthetic_proj"
    claude_dir = proj / ".claude"
    claude_dir.mkdir(parents=True)

    pre_write_hook = tmp_path / "pre_write.py"
    pre_write_hook.write_text(
        "import json, sys\n"
        "payload = json.loads(sys.stdin.read())\n"
        "path = (payload.get('tool_input') or {}).get('path', '')\n"
        "if path.endswith('.db'):\n"
        "    print(json.dumps({'permission': 'deny', 'agent_message': 'DB writes forbidden'}))\n"
        "else:\n"
        "    print(json.dumps({'permission': 'allow'}))\n",
        encoding="utf-8",
    )

    shell_guard_hook = tmp_path / "shell_guard.py"
    shell_guard_hook.write_text(
        "import json, sys\n"
        "payload = json.loads(sys.stdin.read())\n"
        "assert payload['hook_event_name'] == 'beforeShellExecution'\n"
        "print(json.dumps({'hookSpecificOutput': {'permissionDecision': 'deny', "
        "'permissionDecisionReason': f\"blocked shell: {payload.get('command')}\"}}))\n",
        encoding="utf-8",
    )

    post_shell_hook = tmp_path / "post_shell.py"
    post_shell_hook.write_text(
        "import json, sys\n"
        "payload = json.loads(sys.stdin.read())\n"
        "out = payload.get('tool_output', '')\n"
        "print(json.dumps({'hookSpecificOutput': {'additionalContext': f'audited:{out}'}}))\n",
        encoding="utf-8",
    )

    hooks_cfg = {
        "version": 1,
        "hooks": {
            "preToolUse": [
                {"command": f'"{sys.executable}" "{pre_write_hook}"', "matcher": "Write"},
            ],
            "beforeShellExecution": [
                {
                    "command": f'"{sys.executable}" "{shell_guard_hook}"',
                    "matcher": r"sqlite3.*DROP|rm\s+-rf",
                }
            ],
            "postToolUse": [
                {"command": f'"{sys.executable}" "{post_shell_hook}"', "matcher": "Shell"},
            ],
        },
    }
    (claude_dir / "hooks.json").write_text(json.dumps(hooks_cfg), encoding="utf-8")

    # 1a. preToolUse blocks write to .db
    blocked_write = run_bridge_event(
        "tool_call",
        workspace=proj,
        session_id="sid-1",
        omp_tool="write",
        tool_input={"path": "extracted_dbs/mod.db", "content": "x"},
        include_cursor=False,
    )
    assert blocked_write.blocked is True
    assert blocked_write.reason == "DB writes forbidden"

    # 1b. preToolUse allows write to .md
    allowed_write = run_bridge_event(
        "tool_call",
        workspace=proj,
        session_id="sid-1",
        omp_tool="write",
        tool_input={"path": "notes.md", "content": "ok"},
        include_cursor=False,
    )
    assert allowed_write.blocked is False

    # 2a. beforeShellExecution ignores safe bash command
    safe_bash = run_bridge_event(
        "tool_call",
        workspace=proj,
        session_id="sid-1",
        omp_tool="bash",
        tool_input={"command": "python --version"},
        include_cursor=False,
    )
    assert safe_bash.matched == 0
    assert safe_bash.blocked is False

    # 2b. beforeShellExecution blocks matching dangerous bash command
    dangerous_bash = run_bridge_event(
        "tool_call",
        workspace=proj,
        session_id="sid-1",
        omp_tool="bash",
        tool_input={"command": "rm -rf /tmp/target"},
        include_cursor=False,
    )
    assert dangerous_bash.matched == 1
    assert dangerous_bash.blocked is True
    assert "blocked shell: rm -rf /tmp/target" in dangerous_bash.reason

    # 3. postToolUse flattens omp block-list tool_result into tool_output and returns additionalContext
    assert tool_output_text([{"type": "text", "text": "line1"}, {"type": "text", "text": "line2"}]) == "line1\nline2"
    post_res = run_bridge_event(
        "tool_result",
        workspace=proj,
        session_id="sid-1",
        omp_tool="bash",
        tool_input={"command": "echo ok"},
        tool_result=[{"type": "text", "text": "scan-clean"}],
        include_cursor=False,
    )
    assert post_res.blocked is False
    assert post_res.additional_context == "audited:scan-clean"


def test_fail_closed_true_vs_false_on_hook_crash_and_timeout(tmp_path: Path):
    crash_script = tmp_path / "crash_hook.py"
    crash_script.write_text("import sys; sys.stderr.write('boom\\n'); sys.exit(1)\n", encoding="utf-8")

    slow_script = tmp_path / "slow_hook.py"
    slow_script.write_text("import time; time.sleep(5)\n", encoding="utf-8")

    exit2_script = tmp_path / "exit2_hook.py"
    exit2_script.write_text(
        'import sys; sys.stderr.write(\'{"agent_message": "explicit exit-2 deny"}\\n\'); sys.exit(2)\n',
        encoding="utf-8",
    )

    # Case 1: failClosed: false -> crash (exit 1) and timeout both fail OPEN (blocked=False).
    proj_open = tmp_path / "proj_fail_open"
    (proj_open / ".claude").mkdir(parents=True)
    (proj_open / ".claude" / "hooks.json").write_text(
        json.dumps(
            {
                "version": 1,
                "hooks": {
                    "preToolUse": [
                        {
                            "command": f'"{sys.executable}" "{crash_script}"',
                            "matcher": "Write",
                            "failClosed": False,
                        },
                        {
                            "command": f'"{sys.executable}" "{slow_script}"',
                            "matcher": "Edit",
                            "timeout": 150,
                            "failClosed": False,
                        },
                        {
                            "command": f'"{sys.executable}" "{exit2_script}"',
                            "matcher": "Read",
                            "failClosed": False,
                        },
                    ]
                },
            }
        ),
        encoding="utf-8",
    )

    res_open_crash = run_bridge_event(
        "tool_call",
        workspace=proj_open,
        omp_tool="write",
        tool_input={"path": "a.txt"},
        include_cursor=False,
    )
    assert res_open_crash.blocked is False
    assert res_open_crash.runs[0].exit_code == 1

    res_open_timeout = run_bridge_event(
        "tool_call",
        workspace=proj_open,
        omp_tool="edit",
        tool_input={"path": "a.txt"},
        include_cursor=False,
    )
    assert res_open_timeout.blocked is False
    assert res_open_timeout.runs[0].timed_out is True

    # Exit code 2 is ALWAYS an explicit Claude Code deny even when failClosed=False.
    res_exit2 = run_bridge_event(
        "tool_call",
        workspace=proj_open,
        omp_tool="read",
        tool_input={"path": "a.txt"},
        include_cursor=False,
    )
    assert res_exit2.blocked is True
    assert res_exit2.reason == "explicit exit-2 deny"

    # Case 2: failClosed: true -> crash (exit 1) and timeout both BLOCK (blocked=True).
    proj_closed = tmp_path / "proj_fail_closed"
    (proj_closed / ".claude").mkdir(parents=True)
    (proj_closed / ".claude" / "hooks.json").write_text(
        json.dumps(
            {
                "version": 1,
                "hooks": {
                    "preToolUse": [
                        {
                            "command": f'"{sys.executable}" "{crash_script}"',
                            "matcher": "Write",
                            "failClosed": True,
                        },
                        {
                            "command": f'"{sys.executable}" "{slow_script}"',
                            "matcher": "Edit",
                            "timeout": 150,
                            "failClosed": True,
                        },
                    ]
                },
            }
        ),
        encoding="utf-8",
    )

    res_closed_crash = run_bridge_event(
        "tool_call",
        workspace=proj_closed,
        omp_tool="write",
        tool_input={"path": "a.txt"},
        include_cursor=False,
    )
    assert res_closed_crash.blocked is True
    assert "exit 1" in res_closed_crash.reason

    res_closed_timeout = run_bridge_event(
        "tool_call",
        workspace=proj_closed,
        omp_tool="edit",
        tool_input={"path": "a.txt"},
        include_cursor=False,
    )
    assert res_closed_timeout.blocked is True
    assert res_closed_timeout.runs[0].timed_out is True
    assert "timeout" in res_closed_timeout.reason


def test_bridge_cli_subcommands_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    proj = tmp_path / "cli_proj"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "hooks.json").write_text(
        json.dumps(
            {
                "version": 1,
                "hooks": {
                    "preToolUse": [
                        {"command": "python guard.py", "matcher": "Write", "failClosed": True}
                    ]
                },
            }
        ),
        encoding="utf-8",
    )

    assert _cli(["map-event", "session_start"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "omp_event": "session_start",
        "claude_event": "sessionStart",
    }

    assert _cli(["map-tool", "edit"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "omp_tool": "edit",
        "claude_matchers": ["Edit", "StrReplace", "edit"],
    }

    assert _cli(["resolve", "--event", "tool_call", "--tool", "write", "--workspace", str(proj), "--no-cursor"]) == 0
    resolved = json.loads(capsys.readouterr().out)
    assert resolved["matched"] == 1
    assert resolved["any_fail_closed"] is True
