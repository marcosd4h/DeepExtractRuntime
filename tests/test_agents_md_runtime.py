"""Unit tests for open AGENTS.md / CLAUDE.md parity, bootstrap templates,
detached hook workspace resolution, safe cleanup_workspace isolation,
grind-until-done Status: BLOCKED handling, and UTF-8 BOM / rules fallback in
hooks/_scanners.py.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import time
from pathlib import Path

import pytest

import helpers.cleanup_workspace as cleanup_mod
from helpers.session_utils import resolve_hook_workspace_and_agent, scratchpad_path
from hooks._scanners import (
    scan_modules,
    scan_modules_from_extraction_report,
    scan_workspace_rules,
)


_REPO_ROOT = Path(__file__).resolve().parents[1]
_UTF8_BOM = b"\xef\xbb\xbf"


def _load_hook_module(module_alias: str, filename: str):
    hook_path = _REPO_ROOT / "hooks" / filename
    spec = importlib.util.spec_from_file_location(module_alias, str(hook_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_old(path: Path, age_days: int = 30) -> None:
    ts = time.time() - (age_days * 86400)
    os.utime(path, (ts, ts))


# ===========================================================================
# 1. Root & Bootstrap AGENTS.md / CLAUDE.md Parity and No UTF-8 BOM
# ===========================================================================


class TestAgentsMdAndClaudeMdContracts:
    def test_root_agents_md_and_claude_md_byte_identical_no_bom(self):
        agents_path = _REPO_ROOT / "AGENTS.md"
        claude_path = _REPO_ROOT / "CLAUDE.md"
        assert agents_path.is_file()
        assert claude_path.is_file()

        agents_bytes = agents_path.read_bytes()
        claude_bytes = claude_path.read_bytes()
        assert len(agents_bytes) > 0
        assert not agents_bytes.startswith(_UTF8_BOM), "AGENTS.md must not contain a UTF-8 BOM"
        assert not claude_bytes.startswith(_UTF8_BOM), "CLAUDE.md must not contain a UTF-8 BOM"
        assert agents_bytes == claude_bytes, "AGENTS.md and CLAUDE.md must be byte-for-byte identical"

    def test_bootstrap_agents_md_and_claude_md_exist_no_bom_and_match(self):
        boot_agents = _REPO_ROOT / "bootstrap" / "AGENTS.md"
        boot_claude = _REPO_ROOT / "bootstrap" / "CLAUDE.md"
        assert boot_agents.is_file()
        assert boot_claude.is_file()

        boot_agents_bytes = boot_agents.read_bytes()
        boot_claude_bytes = boot_claude.read_bytes()
        assert len(boot_agents_bytes) > 0
        assert not boot_agents_bytes.startswith(_UTF8_BOM), "bootstrap/AGENTS.md must not contain a UTF-8 BOM"
        assert not boot_claude_bytes.startswith(_UTF8_BOM), "bootstrap/CLAUDE.md must not contain a UTF-8 BOM"
        assert boot_agents_bytes == boot_claude_bytes


# ===========================================================================
# 2. Detached Hook Workspace Resolution (Without Rogue .claude/ Creation)
# ===========================================================================


class TestDetachedHookWorkspaceResolution:
    def test_resolve_hook_workspace_and_agent_detached_overlay_and_omp_manifest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        fake_runtime = tmp_path / "runtime_checkout"
        (fake_runtime / "hooks").mkdir(parents=True)

        # 1. Detached workspace via stdin["cwd"] (no .claude/ inside detached_ws)
        detached_ws = tmp_path / "detached_extraction"
        (detached_ws / "extracted_dbs").mkdir(parents=True)
        (detached_ws / "extracted_code").mkdir(parents=True)

        ws_root, agent_dir = resolve_hook_workspace_and_agent(
            {"cwd": str(detached_ws)}, fake_runtime
        )
        assert ws_root == detached_ws.resolve()
        assert agent_dir == fake_runtime.resolve()
        assert not (detached_ws / ".claude").exists()

        # 2. Detached workspace via Cursor stdin["workspace_roots"]
        ws_root2, agent_dir2 = resolve_hook_workspace_and_agent(
            {"workspace_roots": [str(detached_ws)]}, fake_runtime
        )
        assert ws_root2 == detached_ws.resolve()
        assert agent_dir2 == fake_runtime.resolve()
        assert not (detached_ws / ".claude").exists()

        # 3. .omp/.deepextract_runtime.json manifest fallback when stdin has no cwd
        omp_cwd = tmp_path / "omp_project"
        (omp_cwd / ".omp").mkdir(parents=True)
        (omp_cwd / ".omp" / ".deepextract_runtime.json").write_text(
            json.dumps({"version": 1, "project_root": str(detached_ws), "agent_dir": str(fake_runtime)}),
            encoding="utf-8",
        )
        monkeypatch.chdir(omp_cwd)
        ws_root3, agent_dir3 = resolve_hook_workspace_and_agent({}, fake_runtime)
        assert ws_root3 == detached_ws.resolve()
        assert agent_dir3 == fake_runtime.resolve()
        assert not (detached_ws / ".claude").exists()

        # 4. Overlay workspace where .claude/hooks.json exists -> selects overlay .claude
        overlay_ws = tmp_path / "overlay_extraction"
        (overlay_ws / ".claude").mkdir(parents=True)
        (overlay_ws / ".claude" / "hooks.json").write_text('{"version": 1}', encoding="utf-8")
        ws_root4, agent_dir4 = resolve_hook_workspace_and_agent(
            {"cwd": str(overlay_ws)}, fake_runtime
        )
        assert ws_root4 == overlay_ws.resolve()
        assert agent_dir4 == (overlay_ws / ".claude").resolve()

    def test_inject_and_cleanup_hooks_never_create_rogue_claude_dir_in_detached_ws(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ):
        fake_runtime = tmp_path / "fake_runtime"
        for sub in ("hooks/scratchpads", "skills", "agents", "commands", "rules", "cache"):
            (fake_runtime / sub).mkdir(parents=True)
        (fake_runtime / "rules" / "workspace-layout.md").write_text("---\nalwaysApply: true\n---\nbody", encoding="utf-8")

        detached_ws = tmp_path / "detached_ws"
        mod_code = detached_ws / "extracted_code" / "demo_dll"
        mod_code.mkdir(parents=True)
        (detached_ws / "extracted_dbs").mkdir(parents=True)
        (mod_code / "file_info.json").write_text(
            json.dumps({
                "module_name": "demo_dll",
                "basic_file_info": {"file_name": "demo.dll"},
                "function_summary": {"total_functions": 5},
            }),
            encoding="utf-8",
        )

        # Run inject-module-context.py against detached_ws
        inject_mod = _load_hook_module("inject_context_test", "inject-module-context.py")
        monkeypatch.setattr(inject_mod, "_AGENT_DIR", fake_runtime)
        monkeypatch.setattr(
            inject_mod,
            "_read_hook_input",
            lambda: {
                "cwd": str(detached_ws),
                "session_id": "det_sess_01",
                "hook_event_name": "SessionStart",
                "context_level": "full",
            },
        )
        monkeypatch.delenv("CLAUDE_ENV_FILE", raising=False)

        with pytest.raises(SystemExit) as exc_info:
            inject_mod.main()
        assert exc_info.value.code == 0

        out_payload = json.loads(capsys.readouterr().out)
        ctx = out_payload["hookSpecificOutput"]["additionalContext"]
        assert "**1 extracted module(s)**" in ctx
        assert "workspace-layout" in ctx
        assert "fake_runtime/hooks/scratchpads/det_sess_01.md" in ctx
        # Scratchpad directory was created under fake_runtime, NOT inside detached_ws/.claude!
        assert not (detached_ws / ".claude").exists()
        assert (fake_runtime / "hooks" / "scratchpads").is_dir()

        # Run cleanup-workspace.py hook against detached_ws
        cleanup_hook = _load_hook_module("cleanup_hook_test", "cleanup-workspace.py")
        monkeypatch.setattr(cleanup_hook, "_AGENT_DIR", fake_runtime)
        monkeypatch.setattr(cleanup_hook, "read_hook_input", lambda: {"cwd": str(detached_ws)})
        cleanup_hook.main()
        assert json.loads(capsys.readouterr().out) == {}
        assert not (detached_ws / ".claude").exists()


# ===========================================================================
# 3. cleanup_workspace(workspace_root=...) Isolation From _RUNTIME_ROOT
# ===========================================================================


class TestCleanupWorkspaceIsolation:
    def test_explicit_detached_workspace_root_never_touches_runtime_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        # Set up a fake _RUNTIME_ROOT with stale artifacts that would be deleted if touched
        fake_runtime_root = tmp_path / "live_runtime_checkout"
        runtime_old_run = fake_runtime_root / "workspace" / "precious_checkout_run"
        runtime_old_run.mkdir(parents=True)
        (runtime_old_run / "manifest.json").write_text("{}", encoding="utf-8")
        _make_old(runtime_old_run, age_days=60)

        runtime_old_state = fake_runtime_root / "agents" / "code-lifter" / "state" / "precious.json"
        runtime_old_state.parent.mkdir(parents=True)
        runtime_old_state.write_text("{}", encoding="utf-8")
        _make_old(runtime_old_state, age_days=60)

        monkeypatch.setattr(cleanup_mod, "_RUNTIME_ROOT", fake_runtime_root)

        # Detached workspace with NO .claude/ directory
        detached_ws = tmp_path / "detached_storage_dir"
        detached_ws.mkdir()

        res = cleanup_mod.cleanup_workspace(older_than_days=0, workspace_root=detached_ws)
        assert res == {"runs_deleted": 0, "states_deleted": 0}
        assert not (detached_ws / ".claude").exists()
        # _RUNTIME_ROOT artifacts MUST remain completely untouched!
        assert runtime_old_run.is_dir()
        assert runtime_old_state.is_file()

    def test_explicit_agent_dir_cleans_only_that_agent_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        fake_runtime_root = tmp_path / "untouched_runtime"
        untouched_run = fake_runtime_root / "workspace" / "keep_me"
        untouched_run.mkdir(parents=True)
        _make_old(untouched_run, age_days=60)
        monkeypatch.setattr(cleanup_mod, "_RUNTIME_ROOT", fake_runtime_root)

        custom_agent = tmp_path / "custom_agent"
        stale_run = custom_agent / "workspace" / "stale_run"
        stale_run.mkdir(parents=True)
        _make_old(stale_run, age_days=30)

        stale_state = custom_agent / "agents" / "triage" / "state" / "s1.json"
        stale_state.parent.mkdir(parents=True)
        stale_state.write_text("{}", encoding="utf-8")
        _make_old(stale_state, age_days=30)

        res = cleanup_mod.cleanup_workspace(older_than_days=7, agent_dir=custom_agent)
        assert res["runs_deleted"] == 1
        assert res["states_deleted"] == 1
        assert not stale_run.exists()
        assert not stale_state.exists()
        assert untouched_run.is_dir()


# ===========================================================================
# 4. grind-until-done.py Status: BLOCKED Clean Stop
# ===========================================================================


class TestGrindUntilDoneBlockedStatus:
    @pytest.mark.parametrize(
        "status_block",
        [
            "## Status\nBLOCKED",
            "Status: BLOCKED",
        ],
    )
    def test_status_blocked_stops_cleanly_and_preserves_scratchpad(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        status_block: str,
    ):
        grind_mod = _load_hook_module("grind_hook_blocked_test", "grind-until-done.py")

        fake_agent = tmp_path / "agent"
        pads_dir = fake_agent / "hooks" / "scratchpads"
        pads_dir.mkdir(parents=True)

        pad = scratchpad_path("blocked_sess", agent_dir=fake_agent)
        pad.write_text(
            f"# Task: Audit module\n\n## Items\n- [x] Step 1\n- [ ] Step 2 (needs missing symbol server)\n\n{status_block}\n",
            encoding="utf-8",
        )

        completed, pending, parsed_status = grind_mod._parse_scratchpad(pad.read_text(encoding="utf-8"))
        assert completed == ["Step 1"]
        assert len(pending) == 1
        assert parsed_status == "BLOCKED"

        monkeypatch.setattr(grind_mod, "_AGENT_DIR", fake_agent)
        monkeypatch.setattr(grind_mod, "_DEFAULT_SCRATCHPADS_DIR", pads_dir)
        monkeypatch.setattr(grind_mod, "_SCRATCHPADS_DIR", pads_dir)
        monkeypatch.setattr(
            grind_mod,
            "_read_hook_input",
            lambda: {"cwd": str(tmp_path), "session_id": "blocked_sess", "hook_event_name": "Stop"},
        )

        with pytest.raises(SystemExit) as exc_info:
            grind_mod.main()
        assert exc_info.value.code == 0

        # Emits {} (clean stop, no re-invocation block) AND keeps the BLOCKED scratchpad on disk!
        out = json.loads(capsys.readouterr().out)
        assert out == {}
        assert pad.is_file()


# ===========================================================================
# 5. hooks/_scanners.py UTF-8 BOM & Rules Fallback
# ===========================================================================


class TestHookScannersBomAndRulesFallback:
    def test_utf8_bom_extraction_report_and_file_info_parsed(self, tmp_path: Path):
        report_path = tmp_path / "extraction_report.json"
        report_payload = {
            "successful_extractions": [
                {
                    "FileName": "C:\\Windows\\System32\\adhsvc.dll",
                    "DbPath": "C:\\out\\extracted_dbs\\adhsvc_dll_1122334455667788.db",
                }
            ]
        }
        report_path.write_bytes(_UTF8_BOM + json.dumps(report_payload).encode("utf-8"))

        mods = scan_modules_from_extraction_report(report_path)
        assert len(mods) == 1
        assert mods[0]["name"] == "adhsvc_dll"
        assert mods[0]["file_name"] == "adhsvc.dll"
        assert mods[0]["status"] == "COMPLETE"

        # Also verify UTF-8 BOM on file_info.json in scan_modules
        code_dir = tmp_path / "extracted_code"
        mod_dir = code_dir / "adhsvc_dll"
        mod_dir.mkdir(parents=True)
        fi_payload = {
            "module_name": "adhsvc_dll",
            "basic_file_info": {"file_name": "adhsvc.dll", "size_bytes": 40960},
            "function_summary": {"total_functions": 360},
        }
        (mod_dir / "file_info.json").write_bytes(_UTF8_BOM + json.dumps(fi_payload).encode("utf-8"))

        scanned = scan_modules(code_dir)
        assert len(scanned) == 1
        assert scanned[0]["name"] == "adhsvc_dll"
        assert scanned[0]["total_functions"] == 360

    def test_scan_workspace_rules_cursor_mdc_claude_md_and_agent_dir_fallbacks(self, tmp_path: Path):
        ws = tmp_path / "ws"
        ws.mkdir()
        detached_agent = tmp_path / "detached_agent"
        (detached_agent / "rules").mkdir(parents=True)
        (detached_agent / "rules" / "README.md").write_text("# Ignore me", encoding="utf-8")
        (detached_agent / "rules" / "script-invocation-guide.md").write_text("rule", encoding="utf-8")
        (detached_agent / "rules" / "workspace-layout.md").write_text("rule", encoding="utf-8")

        # 1. Detached workspace (no .cursor/rules, no ws/.claude/rules) -> falls back to agent_dir/rules/*.md
        assert scan_workspace_rules(ws, detached_agent) == [
            "script-invocation-guide",
            "workspace-layout",
        ]

        # 2. Workspace with .claude/rules/*.md (no .cursor/rules) -> uses ws/.claude/rules/*.md
        claude_rules = ws / ".claude" / "rules"
        claude_rules.mkdir(parents=True)
        (claude_rules / "README.md").write_text("# Ignore", encoding="utf-8")
        (claude_rules / "cache-conventions.md").write_text("rule", encoding="utf-8")
        assert scan_workspace_rules(ws, detached_agent) == ["cache-conventions"]

        # 3. Workspace with .cursor/rules/*.mdc -> prefers .cursor/rules/*.mdc
        cursor_rules = ws / ".cursor" / "rules"
        cursor_rules.mkdir(parents=True)
        (cursor_rules / "error-handling.mdc").write_text("rule", encoding="utf-8")
        assert scan_workspace_rules(ws, detached_agent) == ["error-handling"]
