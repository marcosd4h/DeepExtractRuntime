"""Live and structural tests for omp/extensions/claude-hooks-bridge.ts.

Exercises the real TypeScript extension directly inside ``omp.exe --mode rpc``
(offline, zero network / LLM API calls) across:
1. Static/structural TS contract assertions (always run, no external binary).
2. Standalone-detached layout staged via ``bin/deepextract-omp --prepare-only``
   including spaces in Windows paths: verifies native TS load with zero errors,
   ``.omp/.deepextract_runtime.json`` discovery, Python bridge health probe,
   end-to-end ``session_start`` / ``session_stop`` / ``session_shutdown`` hook
   execution, and zero rogue ``.claude/`` creation.
3. Installed ``.claude/`` overlay layout (explicit ``--extension`` without
   manifest): verifies live grind-loop ``Stop`` blocking on a pending session
   scratchpad, clean stop + auto-deletion on ``Status: DONE``, and live
   ``SessionEnd`` stale-run eviction while preserving fresh runs.

Live ``omp`` tests skip cleanly when ``omp`` is not installed on ``PATH``.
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

_AGENT_DIR = Path(__file__).resolve().parent.parent
if str(_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENT_DIR))

from helpers.omp_rpc_client import OmpRpcClient

_BRIDGE_TS = _AGENT_DIR / "omp" / "extensions" / "claude-hooks-bridge.ts"
_OMP_BIN = shutil.which("omp")
_REQUIRES_OMP = pytest.mark.skipif(
    _OMP_BIN is None,
    reason="omp binary not found on PATH",
)


def _populate_synthetic_module(project_dir: Path, mod_name: str = "demo_dll") -> None:
    """Create a minimal Schema v4 module fixture inside *project_dir*."""
    mod_dir = project_dir / "extracted_code" / mod_name
    mod_dir.mkdir(parents=True, exist_ok=True)
    file_name = mod_name.replace("_", ".")
    (mod_dir / "file_info.json").write_text(
        json.dumps(
            {
                "module_name": mod_name,
                "basic_file_info": {
                    "file_name": file_name,
                    "file_path": f"C:\\Windows\\System32\\{file_name}",
                    "size_bytes": 8192,
                    "md5_hash": "0123456789abcdef0123456789abcdef",
                },
                "pe_version_info": {
                    "file_description": "Synthetic OMP Bridge Fixture",
                    "product_name": "Windows",
                    "company_name": "Microsoft Corporation",
                    "file_version": "10.0.26100.1",
                },
                "function_summary": {
                    "total_functions": 7,
                    "class_methods": [],
                    "standalone_functions": ["DemoEntry"],
                },
                "entry_points": [{"name": "DemoEntry"}],
                "exports": [{"function_name": "DemoEntry"}],
                "imports": [],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    dbs_dir = project_dir / "extracted_dbs"
    dbs_dir.mkdir(parents=True, exist_ok=True)
    db_path = dbs_dir / f"{mod_name}_0123456789abcdef.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("CREATE TABLE schema_version (version INTEGER)")
        conn.execute("INSERT INTO schema_version VALUES (4)")
        conn.commit()
    finally:
        conn.close()


def _make_isolated_overlay_project(project_dir: Path) -> Path:
    """Create a self-contained ``<project>/.claude/`` overlay inside *project_dir*."""
    overlay = project_dir / ".claude"
    (overlay / "hooks" / "scratchpads").mkdir(parents=True, exist_ok=True)
    (overlay / "workspace").mkdir(parents=True, exist_ok=True)
    (overlay / "cache").mkdir(parents=True, exist_ok=True)
    shutil.copy2(_AGENT_DIR / "hooks.json", overlay / "hooks.json")
    for pyf in (_AGENT_DIR / "hooks").glob("*.py"):
        shutil.copy2(pyf, overlay / "hooks" / pyf.name)
    (overlay / "rules").mkdir(parents=True, exist_ok=True)
    (overlay / "rules" / "workspace-layout.md").write_text(
        "---\ndescription: test\nalwaysApply: true\n---\n# Layout\n",
        encoding="utf-8",
    )
    for reg_dir in ("skills", "agents", "commands"):
        d = overlay / reg_dir
        d.mkdir(parents=True, exist_ok=True)
        (d / "registry.json").write_text("{}\n", encoding="utf-8")
    _populate_synthetic_module(project_dir)
    return overlay


def _wait_for_file(path: Path, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.is_file():
            return True
        time.sleep(0.05)
    return path.is_file()


def _base_rpc_argv(project_dir: Path, extra_args: list[str] | None = None) -> list[str]:
    assert _OMP_BIN is not None
    argv = [
        _OMP_BIN,
        "--mode",
        "rpc",
        "--cwd",
        str(project_dir),
        "--session-dir",
        str(project_dir / "work" / "omp" / "transcripts"),
        "--model",
        "openai/gpt-4o-mini",
        "--no-lsp",
        "--offline",
        "--approval-mode",
        "yolo",
    ]
    if extra_args:
        argv.extend(extra_args)
    return argv


def _safe_cleanup_project(project_dir: Path) -> None:
    """Safely remove *project_dir* including Windows NTFS junctions."""
    for _ in range(5):
        if not project_dir.exists():
            return
        try:
            shutil.rmtree(project_dir)
            return
        except PermissionError:
            time.sleep(0.2)
    shutil.rmtree(project_dir, ignore_errors=True)


# ===========================================================================
# 1. Static / Structural TypeScript Extension Contract Tests
# ===========================================================================


class TestClaudeHooksBridgeStaticContract:
    def test_bridge_ts_exists_and_declares_all_lifecycle_handlers(self):
        assert _BRIDGE_TS.is_file()
        raw = _BRIDGE_TS.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), "claude-hooks-bridge.ts must not have UTF-8 BOM"
        text = raw.decode("utf-8")

        # Expected exports and ExtensionAPI event subscriptions
        assert "export function resolvePython(" in text
        assert "export function ensureLayout(" in text
        assert "export default function claudeHooksBridge(" in text
        for event_name in (
            "session_start",
            "before_agent_start",
            "tool_call",
            "tool_result",
            "session_stop",
            "session_shutdown",
        ):
            assert f'pi.on("{event_name}"' in text, f"Missing pi.on({event_name!r}) handler"
        assert 'pi.registerCommand("deepextract-hooks-status"' in text

    def test_bridge_ts_windows_safety_guards(self):
        text = _BRIDGE_TS.read_text(encoding="utf-8")
        # Windows probe order prefers "python" over MS Store "python3" stub
        assert 'process.platform === "win32" ? ["python", "python3"] : ["python3", "python"]' in text
        assert "windowsHide: true" in text
        # Case-insensitive path comparison helper on win32
        assert "function samePath(" in text
        # PID-scoped atomic temp file prevents concurrent rename races
        assert "${file}.${process.pid}.tmp" in text


# ===========================================================================
# 2. Live omp.exe Integration Tests (Offline, Zero LLM API Calls)
# ===========================================================================


@_REQUIRES_OMP
class TestClaudeHooksBridgeLiveOmp:
    def test_live_detached_prepare_only_with_spaces_autoloads_bridge_and_runs_lifecycle(
        self, tmp_path: Path
    ):
        project_dir = tmp_path / "detached project with spaces"
        project_dir.mkdir()
        try:
            _populate_synthetic_module(project_dir, "demo_dll")

            # Stage via bin/deepextract-omp --prepare-only
            prep = subprocess.run(
                [
                    sys.executable,
                    str(_AGENT_DIR / "bin" / "deepextract-omp"),
                    "--prepare-only",
                    "--project",
                    str(project_dir),
                    "--",
                    "--model",
                    "openai/gpt-4o-mini",
                    "-p",
                    "ping",
                ],
                capture_output=True,
                text=True,
                cwd=str(_AGENT_DIR.parent),
                timeout=30,
                check=False,
            )
            assert prep.returncode == 0, prep.stderr
            plan = json.loads(prep.stdout)
            assert plan["status"] == "prepared"
            assert (project_dir / ".omp" / ".deepextract_runtime.json").is_file()
            assert (project_dir / ".omp" / "extensions" / "claude-hooks-bridge.ts").is_file()

            # Launch real omp.exe --mode rpc (autoloads .omp/extensions/claude-hooks-bridge.ts)
            client = OmpRpcClient(
                _base_rpc_argv(project_dir),
                cwd=str(project_dir),
                extra_env={
                    "DEEPEXTRACT_CONTEXT_LEVEL": "minimal",
                    "OPENAI_API_KEY": "sk-test-offline-never-sent",
                },
            )
            try:
                state = client.get_state()
                assert state.get("sessionId"), "Expected active omp sessionId"
                health_path = project_dir / "work" / ".session_state" / "omp_hooks_bridge_health.json"
                assert _wait_for_file(health_path, timeout_s=5.0), (
                    f"Bridge health file not written; omp stderr: {client._stderr_text()}"
                )
            finally:
                client.close()

            # Wait briefly for session_shutdown to flush status file
            status_path = project_dir / "work" / ".session_state" / "omp_hooks_bridge_status.json"
            assert _wait_for_file(status_path, timeout_s=5.0)
            time.sleep(0.3)

            health = json.loads(health_path.read_text(encoding="utf-8"))
            assert health["probe_ok"] is True
            assert health["probe_error"] is None
            assert health["bridge_script_exists"] is True
            assert Path(health["workspace"]).resolve() == project_dir.resolve()
            assert Path(health["agent_dir"]).resolve() == _AGENT_DIR.resolve()
            assert Path(health["python"]).resolve() == Path(sys.executable).resolve()

            status = json.loads(status_path.read_text(encoding="utf-8"))
            recent = status.get("recent", [])
            events = [e["omp_event"] for e in recent]
            assert "session_start" in events
            assert "session_stop" in events
            assert "session_shutdown" in events

            start_ev = next(e for e in recent if e["omp_event"] == "session_start")
            assert start_ev["claude_event"] == "sessionStart"
            assert start_ev["runs"][0]["exit_code"] == 0
            assert start_ev["additional_context_chars"] > 100

            for ev in recent:
                for run in ev["runs"]:
                    assert run["exit_code"] == 0, f"Hook failed in {ev}: {run}"
                    assert run["timed_out"] is False
                    assert run["error"] is None

            # Detached workspace must never get a rogue .claude/ directory
            assert not (project_dir / ".claude").exists()
        finally:
            _safe_cleanup_project(project_dir)

    def test_live_overlay_grind_loop_pending_blocks_and_session_end_cleans_stale_runs(
        self, tmp_path: Path
    ):
        project_dir = tmp_path / "overlay_project"
        project_dir.mkdir()
        try:
            overlay = _make_isolated_overlay_project(project_dir)

            # Create one stale (>48h) and one fresh workspace run dir to verify SessionEnd cleanup
            stale_run = overlay / "workspace" / "stale_run_72h"
            fresh_run = overlay / "workspace" / "fresh_run_now"
            stale_run.mkdir(parents=True)
            fresh_run.mkdir(parents=True)
            old_ts = time.time() - (72 * 3600)
            os.utime(stale_run, (old_ts, old_ts))

            client = OmpRpcClient(
                _base_rpc_argv(
                    project_dir,
                    extra_args=["--extension", str(_BRIDGE_TS)],
                ),
                cwd=str(project_dir),
                extra_env={
                    "DEEPEXTRACT_CONTEXT_LEVEL": "minimal",
                    "OPENAI_API_KEY": "sk-test-offline-never-sent",
                    "PYTHONPATH": str(_AGENT_DIR),
                },
            )
            try:
                state = client.get_state()
                health_path = project_dir / "work" / ".session_state" / "omp_hooks_bridge_health.json"
                assert _wait_for_file(health_path, timeout_s=5.0), (
                    f"Overlay health file missing; omp stderr: {client._stderr_text()}"
                )
                health = json.loads(health_path.read_text(encoding="utf-8"))
                sid = health["session_id"]
                assert sid == state.get("sessionId")

                # Write an active pending scratchpad for THIS session inside isolated overlay
                pad_file = overlay / "hooks" / "scratchpads" / f"{sid}.md"
                pad_file.write_text(
                    "# Task: Live Overlay Grind Test\n\n"
                    "## Items\n"
                    "- [x] Item 1\n"
                    "- [ ] Item 2 pending verification\n\n"
                    "## Status\n"
                    "IN_PROGRESS\n",
                    encoding="utf-8",
                )
            finally:
                client.close()

            status_path = project_dir / "work" / ".session_state" / "omp_hooks_bridge_status.json"
            assert _wait_for_file(status_path, timeout_s=5.0)
            time.sleep(0.3)

            health = json.loads(health_path.read_text(encoding="utf-8"))
            assert health["probe_ok"] is True
            assert Path(health["agent_dir"]).resolve() == overlay.resolve()

            status = json.loads(status_path.read_text(encoding="utf-8"))
            recent = status.get("recent", [])
            stop_ev = next(e for e in recent if e["omp_event"] == "session_stop")
            assert stop_ev["claude_event"] == "stop"
            assert stop_ev["blocked"] is True
            assert stop_ev["continue_session"] is True
            assert "Item 2 pending verification" in stop_ev["reason"]
            assert pad_file.is_file(), "Pending scratchpad should remain on disk"

            shutdown_ev = next(e for e in recent if e["omp_event"] == "session_shutdown")
            assert shutdown_ev["claude_event"] == "sessionEnd"
            assert shutdown_ev["runs"][0]["exit_code"] == 0
            assert not stale_run.exists(), "Stale run (>48h) must be evicted by SessionEnd hook"
            assert fresh_run.exists(), "Fresh run must be preserved by SessionEnd hook"
        finally:
            _safe_cleanup_project(project_dir)

    def test_live_overlay_grind_loop_done_stops_cleanly_and_deletes_scratchpad(
        self, tmp_path: Path
    ):
        project_dir = tmp_path / "overlay_done_project"
        project_dir.mkdir()
        try:
            overlay = _make_isolated_overlay_project(project_dir)

            client = OmpRpcClient(
                _base_rpc_argv(
                    project_dir,
                    extra_args=["--extension", str(_BRIDGE_TS)],
                ),
                cwd=str(project_dir),
                extra_env={
                    "DEEPEXTRACT_CONTEXT_LEVEL": "minimal",
                    "OPENAI_API_KEY": "sk-test-offline-never-sent",
                    "PYTHONPATH": str(_AGENT_DIR),
                },
            )
            try:
                client.get_state()
                health_path = project_dir / "work" / ".session_state" / "omp_hooks_bridge_health.json"
                assert _wait_for_file(health_path, timeout_s=5.0)
                sid = json.loads(health_path.read_text(encoding="utf-8"))["session_id"]

                pad_file = overlay / "hooks" / "scratchpads" / f"{sid}.md"
                pad_file.write_text(
                    "# Task: Completed\n\n## Items\n- [x] Done item\n\n## Status\nDONE\n",
                    encoding="utf-8",
                )
            finally:
                client.close()

            status_path = project_dir / "work" / ".session_state" / "omp_hooks_bridge_status.json"
            assert _wait_for_file(status_path, timeout_s=5.0)
            time.sleep(0.3)

            status = json.loads(status_path.read_text(encoding="utf-8"))
            stop_ev = next(e for e in status["recent"] if e["omp_event"] == "session_stop")
            assert stop_ev["blocked"] is False
            assert stop_ev["continue_session"] is False
            assert not pad_file.exists(), "DONE scratchpad must be auto-deleted by grind hook"
        finally:
            _safe_cleanup_project(project_dir)
