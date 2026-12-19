"""Regression tests for hooks, rule twins, and AGENTS/CLAUDE doc fixes.

Covers:
- Bug #14: ``grind-until-done.py`` sanitizes ``session_id`` identically to
  ``inject-module-context.py`` before locating the session scratchpad.
- Bug #27: ``inject-module-context.py`` respects an explicit stdin
  ``context_level`` (including ``"standard"``) even when
  ``DEEPEXTRACT_CONTEXT_LEVEL`` is set in the environment.
- Bug #33: ``rules/script-invocation-guide.md`` and its ``.mdc`` twins document
  the real CLI flags of ``index_functions.py`` and ``query_function.py`` while
  staying synchronized with LF line endings and no UTF-8 BOM.
- Bug #26: ``AGENTS.md`` and ``CLAUDE.md`` stay byte-identical and do not
  reference the nonexistent ``/verify-decompiler`` command.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_AGENT_DIR = Path(__file__).resolve().parent.parent
if str(_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENT_DIR))

from helpers.session_utils import sanitize_session_id


def _load_hook(alias: str, filename: str):
    hook_path = _AGENT_DIR / "hooks" / filename
    spec = importlib.util.spec_from_file_location(alias, str(hook_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _setup_minimal_runtime(tmp_path: Path) -> tuple[Path, Path]:
    ws = tmp_path / "ws"
    agent = ws / ".claude"
    for sub in ("hooks/scratchpads", "skills", "agents", "commands", "rules", "cache"):
        (agent / sub).mkdir(parents=True)
    (agent / "hooks.json").write_text('{"version": 1, "hooks": {}}', encoding="utf-8")
    (ws / "extracted_code").mkdir(parents=True)
    (ws / "extracted_dbs").mkdir(parents=True)
    return ws, agent


# ===========================================================================
# Bug #14: grind-until-done.py session_id sanitization parity
# ===========================================================================


class TestGrindHookSessionIdSanitization:
    @pytest.mark.parametrize("platform_payload,expected_key", [
        ({"hook_event_name": "Stop", "session_id": "test:hook session 99999"}, "decision"),
        ({"conversation_id": "test:hook session 99999"}, "followup_message"),
    ])
    def test_grind_finds_sanitized_session_scratchpad(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        platform_payload: dict,
        expected_key: str,
    ):
        ws, agent = _setup_minimal_runtime(tmp_path)
        pads_dir = agent / "hooks" / "scratchpads"
        raw_sid = "test:hook session 99999"
        safe_sid = sanitize_session_id(raw_sid)
        assert safe_sid == "test_hook_session_99999"

        pad = pads_dir / f"{safe_sid}.md"
        pad.write_text(
            "# Task: Sanitized SID test\n\n"
            "## Items\n"
            "- [x] Done item\n"
            "- [ ] Pending item\n\n"
            "## Status\n"
            "IN_PROGRESS\n",
            encoding="utf-8",
        )

        grind_mod = _load_hook("grind_bug14_test", "grind-until-done.py")
        monkeypatch.delenv("AGENT_SESSION_ID", raising=False)
        monkeypatch.setattr(grind_mod, "_AGENT_DIR", agent)
        monkeypatch.setattr(grind_mod, "_DEFAULT_SCRATCHPADS_DIR", pads_dir)
        monkeypatch.setattr(grind_mod, "_SCRATCHPADS_DIR", pads_dir)
        payload = {**platform_payload, "cwd": str(ws)}
        monkeypatch.setattr(grind_mod, "_read_hook_input", lambda: payload)

        with pytest.raises(SystemExit) as exc_info:
            grind_mod.main()
        assert exc_info.value.code == 0

        output = json.loads(capsys.readouterr().out)
        assert expected_key in output
        if expected_key == "decision":
            assert output["decision"] == "block"
            assert "Pending item" in output["reason"]
        else:
            assert "Pending item" in output["followup_message"]
        assert pad.is_file()

    def test_inject_and_grind_agree_on_sanitized_scratchpad_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ):
        ws, agent = _setup_minimal_runtime(tmp_path)
        pads_dir = agent / "hooks" / "scratchpads"
        raw_sid = "org/user:session 42"

        inject_mod = _load_hook("inject_bug14_parity", "inject-module-context.py")
        monkeypatch.delenv("AGENT_SESSION_ID", raising=False)
        monkeypatch.delenv("CLAUDE_ENV_FILE", raising=False)
        monkeypatch.delenv("DEEPEXTRACT_CONTEXT_LEVEL", raising=False)
        monkeypatch.setattr(inject_mod, "_AGENT_DIR", agent)
        monkeypatch.setattr(
            inject_mod,
            "_read_hook_input",
            lambda: {
                "hook_event_name": "SessionStart",
                "session_id": raw_sid,
                "cwd": str(ws),
                "context_level": "minimal",
            },
        )
        with pytest.raises(SystemExit) as exc_info:
            inject_mod.main()
        assert exc_info.value.code == 0

        ctx = json.loads(capsys.readouterr().out)["hookSpecificOutput"]["additionalContext"]
        match = re.search(r"Scratchpad: `([^`]+)`", ctx)
        assert match is not None
        advertised_pad = ws / match.group(1)
        assert advertised_pad.parent.resolve() == pads_dir.resolve()

        # Write pending checklist to the exact path inject-module-context advertised
        advertised_pad.write_text(
            "# Task: Parity\n\n## Items\n- [ ] Remaining work\n\n## Status\nIN_PROGRESS\n",
            encoding="utf-8",
        )

        grind_mod = _load_hook("grind_bug14_parity", "grind-until-done.py")
        monkeypatch.setattr(grind_mod, "_AGENT_DIR", agent)
        monkeypatch.setattr(grind_mod, "_DEFAULT_SCRATCHPADS_DIR", pads_dir)
        monkeypatch.setattr(grind_mod, "_SCRATCHPADS_DIR", pads_dir)
        monkeypatch.setattr(
            grind_mod,
            "_read_hook_input",
            lambda: {"hook_event_name": "Stop", "session_id": raw_sid, "cwd": str(ws)},
        )
        with pytest.raises(SystemExit) as exc_info:
            grind_mod.main()
        assert exc_info.value.code == 0

        stop_out = json.loads(capsys.readouterr().out)
        assert stop_out.get("decision") == "block"
        assert "Remaining work" in stop_out.get("reason", "")

    def test_traversal_session_id_cannot_escape_scratchpads_dir(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ):
        ws, agent = _setup_minimal_runtime(tmp_path)
        pads_dir = agent / "hooks" / "scratchpads"
        outside_file = tmp_path / "escape.md"
        outside_file.write_text(
            "# Task: Outside\n\n## Items\n- [ ] Should never read\n\n## Status\nIN_PROGRESS\n",
            encoding="utf-8",
        )

        grind_mod = _load_hook("grind_bug14_traversal", "grind-until-done.py")
        monkeypatch.delenv("AGENT_SESSION_ID", raising=False)
        monkeypatch.setattr(grind_mod, "_AGENT_DIR", agent)
        monkeypatch.setattr(grind_mod, "_DEFAULT_SCRATCHPADS_DIR", pads_dir)
        monkeypatch.setattr(grind_mod, "_SCRATCHPADS_DIR", pads_dir)
        monkeypatch.setattr(
            grind_mod,
            "_read_hook_input",
            lambda: {"hook_event_name": "Stop", "session_id": "../../../../escape", "cwd": str(ws)},
        )
        with pytest.raises(SystemExit) as exc_info:
            grind_mod.main()
        assert exc_info.value.code == 0
        assert json.loads(capsys.readouterr().out) == {}


# ===========================================================================
# Bug #27: inject-module-context.py stdin context_level precedence over env
# ===========================================================================


class TestInjectContextLevelPrecedence:
    @pytest.mark.parametrize(
        "stdin_level,env_level,expected",
        [
            ("standard", "full", "standard"),
            ("standard", "minimal", "standard"),
            (" STANDARD ", "full", "standard"),
            ("minimal", "full", "minimal"),
            ("full", "minimal", "full"),
            (None, "full", "full"),
            ("", "minimal", "minimal"),
            ("invalid_value", "full", "full"),
            (None, None, "standard"),
        ],
    )
    def test_stdin_explicit_context_level_overrides_env(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        stdin_level: str | None,
        env_level: str | None,
        expected: str,
    ):
        ws, agent = _setup_minimal_runtime(tmp_path)
        inject_mod = _load_hook("inject_bug27_test", "inject-module-context.py")

        monkeypatch.delenv("AGENT_SESSION_ID", raising=False)
        monkeypatch.delenv("CLAUDE_ENV_FILE", raising=False)
        if env_level is None:
            monkeypatch.delenv("DEEPEXTRACT_CONTEXT_LEVEL", raising=False)
        else:
            monkeypatch.setenv("DEEPEXTRACT_CONTEXT_LEVEL", env_level)

        stdin_payload: dict = {
            "hook_event_name": "SessionStart",
            "session_id": "ctx-precedence-sess",
            "cwd": str(ws),
        }
        if stdin_level is not None:
            stdin_payload["context_level"] = stdin_level

        monkeypatch.setattr(inject_mod, "_AGENT_DIR", agent)
        monkeypatch.setattr(inject_mod, "_read_hook_input", lambda: stdin_payload)

        with pytest.raises(SystemExit) as exc_info:
            inject_mod.main()
        assert exc_info.value.code == 0

        ctx = json.loads(capsys.readouterr().out)["hookSpecificOutput"]["additionalContext"]
        assert f"**Context level**: `{expected}`" in ctx


# ===========================================================================
# Bug #33 & Bug #26: script-invocation-guide twins & AGENTS/CLAUDE consistency
# ===========================================================================


class TestRulesAndAgentsDocsConsistency:
    def test_script_invocation_guide_flags_and_twins_synced(self):
        md_path = _AGENT_DIR / "rules" / "script-invocation-guide.md"
        bundled_mdc = _AGENT_DIR / ".cursor" / "rules" / "script-invocation-guide.mdc"
        installed_mdc = _AGENT_DIR.parent / ".cursor" / "rules" / "script-invocation-guide.mdc"

        assert md_path.is_file()
        assert bundled_mdc.is_file()

        md_bytes = md_path.read_bytes()
        bundled_bytes = bundled_mdc.read_bytes()
        assert not md_bytes.startswith(b"\xef\xbb\xbf")
        assert not bundled_bytes.startswith(b"\xef\xbb\xbf")
        assert b"\r" not in md_bytes
        assert b"\r" not in bundled_bytes

        if installed_mdc.is_file():
            assert installed_mdc.read_bytes() == bundled_bytes

        md_text = md_bytes.decode("utf-8")
        bundled_text = bundled_bytes.decode("utf-8")
        md_body = md_text[md_text.find("\n---\n", 4) + 5 :]
        mdc_body = bundled_text[bundled_text.find("\n---\n", 4) + 5 :]
        assert md_body == mdc_body

        # Stale flags must be gone
        assert "--by-library" not in md_body
        assert "index_functions.py          [--module NAME" not in md_body
        assert "query_function.py           <function> [--module NAME]" not in md_body

        # Accurate flags must be documented
        assert "index_functions.py          [<module> | --all]" in md_body
        assert "--library TAG" in md_body
        assert "--by-file" in md_body
        assert "query_function.py           --function <name>" in md_body
        assert "--direction export|import|both" in md_body

    def test_agents_md_and_claude_md_identical_and_no_stale_verify_decompiler(self):
        agents_path = _AGENT_DIR / "AGENTS.md"
        claude_path = _AGENT_DIR / "CLAUDE.md"
        registry_path = _AGENT_DIR / "commands" / "registry.json"

        agents_bytes = agents_path.read_bytes()
        claude_bytes = claude_path.read_bytes()
        assert agents_bytes == claude_bytes
        assert not agents_bytes.startswith(b"\xef\xbb\xbf")
        assert b"\r" not in agents_bytes

        text = agents_bytes.decode("utf-8")
        assert "/verify-decompiler" not in text

        # Every slash command referenced in the Getting Started section must exist
        registry = json.loads(registry_path.read_text(encoding="utf-8")).get("commands", {})
        getting_started = text.split("## Getting Started", 1)[1].split("## Architecture", 1)[0]
        mentioned = set(re.findall(r"`/([a-z][a-z0-9-]*)`", getting_started))
        assert mentioned, "Expected slash commands in Getting Started section"
        missing = sorted(cmd for cmd in mentioned if cmd not in registry)
        assert not missing, f"Getting Started references unknown commands: {missing}"

    def test_gitattributes_enforces_lf_for_rules_and_code(self):
        gitattrs = _AGENT_DIR / ".gitattributes"
        assert gitattrs.is_file()
        raw = gitattrs.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), ".gitattributes must not have UTF-8 BOM"
        assert b"\r" not in raw, ".gitattributes must use strict LF line endings"
        lines = {
            line.strip()
            for line in raw.decode("utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for expected in (
            "*.md text eol=lf",
            "*.mdc text eol=lf",
            "*.py text eol=lf",
            "*.ts text eol=lf",
            "*.json text eol=lf",
            "*.yaml text eol=lf",
            "*.yml text eol=lf",
            "*.sh text eol=lf",
            "rules/*.md text eol=lf",
            ".cursor/rules/*.mdc text eol=lf",
            "*.cmd text eol=crlf",
        ):
            assert expected in lines, f"Missing {expected!r} in .gitattributes"
