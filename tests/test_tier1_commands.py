"""Regression tests for upstreamed Tier-1 Slice A & D commands.

Covers:
  - Slice A commands: com-audit, rpc-audit, winrt-audit, dispatch-audit
  - Slice D commands: lookup, build-agents-md, workflow-artifacts
  - helpers/command_validation.py & validate_command_args.py CLI
  - commands/registry.json & commands/README.md sync (35 total public commands)
  - Zero dead script/skill/agent/rule/command references
  - Zero private-only leaked terms & strict LF / no BOM hygiene
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from helpers.command_validation import _COMMAND_REQUIREMENTS, validate_command_args

AGENT_DIR = Path(__file__).resolve().parent.parent
COMMANDS_DIR = AGENT_DIR / "commands"
COMMAND_REGISTRY_PATH = COMMANDS_DIR / "registry.json"
SKILL_REGISTRY_PATH = AGENT_DIR / "skills" / "registry.json"
AGENT_REGISTRY_PATH = AGENT_DIR / "agents" / "registry.json"
COMMANDS_README_PATH = COMMANDS_DIR / "README.md"
VALIDATE_CLI = AGENT_DIR / "helpers" / "validate_command_args.py"

SLICE_A_COMMANDS = ("com-audit", "rpc-audit", "winrt-audit", "dispatch-audit")
SLICE_D_COMMANDS = ("lookup", "build-agents-md", "workflow-artifacts")
TIER1_COMMANDS = SLICE_A_COMMANDS + SLICE_D_COMMANDS

PRIVATE_LEAK_TERMS = (
    "bug-oracle",
    "msrc-",
    "bounty",
    "proxmox",
    "hyperv",
    "vmbus",
    "exploit-development",
    "poc-generator",
    "poc-developer",
    "dos-scanner",
    "freeform-scanner",
    "wesp_insider",
    "escrow.py",
    "validate_scanner_run.py",
    "consolidate_scanner_results.py",
    "record_subagent_response.py",
    "document-writing-style.md",
    "read-writing-style-before-md-write.md",
    "ida-remote-operations.md",
    "ai-scanner-orchestration-detail.md",
    "work/scratchpads",
)


def _load_command_registry() -> dict[str, dict]:
    return json.loads(COMMAND_REGISTRY_PATH.read_text(encoding="utf-8"))["commands"]


def _load_skill_registry() -> dict[str, dict]:
    return json.loads(SKILL_REGISTRY_PATH.read_text(encoding="utf-8"))["skills"]


def _load_agent_registry() -> dict[str, dict]:
    return json.loads(AGENT_REGISTRY_PATH.read_text(encoding="utf-8"))["agents"]


# ===================================================================
# 1. Registry & README Sync (35 Public Commands)
# ===================================================================


class TestTier1CommandRegistryAndReadme:
    def test_total_public_command_count_is_35(self):
        reg = _load_command_registry()
        md_files = sorted(p.name for p in COMMANDS_DIR.glob("*.md") if p.name != "README.md")
        assert len(reg) == 35
        assert len(md_files) == 35

    @pytest.mark.parametrize("cmd", TIER1_COMMANDS)
    def test_command_registered_and_md_exists(self, cmd: str):
        reg = _load_command_registry()
        assert cmd in reg, f"/{cmd} missing from commands/registry.json"
        meta = reg[cmd]
        assert meta["file"] == f"{cmd}.md"
        assert (COMMANDS_DIR / meta["file"]).is_file()

    @pytest.mark.parametrize("cmd", SLICE_A_COMMANDS)
    def test_slice_a_registry_contracts(self, cmd: str):
        reg = _load_command_registry()
        meta = reg[cmd]
        assert meta["grind_loop"] is True
        assert meta["workspace_protocol"] is True
        assert "security-auditor" in meta["agents_used"]
        assert "decompiled-code-extractor" in meta["skills_used"]

    @pytest.mark.parametrize("cmd", SLICE_D_COMMANDS)
    def test_slice_d_registry_contracts(self, cmd: str):
        reg = _load_command_registry()
        meta = reg[cmd]
        assert meta["grind_loop"] is False
        assert meta["workspace_protocol"] is False
        assert meta["agents_used"] == []
        assert len(meta["skills_used"]) == 1

    @pytest.mark.parametrize("cmd", TIER1_COMMANDS)
    def test_command_listed_in_readme_table_details_and_files(self, cmd: str):
        readme = COMMANDS_README_PATH.read_text(encoding="utf-8")
        assert f"| `/{cmd}`" in readme, f"/{cmd} missing from README summary table"
        assert f"### `/{cmd}`" in readme, f"/{cmd} missing from README Command Details"
        assert f"{cmd}.md" in readme, f"{cmd}.md missing from README Files tree"

    def test_readme_tables_remain_aligned(self):
        lines = COMMANDS_README_PATH.read_text(encoding="utf-8").splitlines()
        in_code = False
        table_pipes: int | None = None
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("```"):
                in_code = not in_code
                table_pipes = None
                continue
            if in_code:
                continue
            if stripped.startswith("|") and stripped.endswith("|"):
                pipes = stripped.count("|")
                if table_pipes is None:
                    table_pipes = pipes
                else:
                    assert pipes == table_pipes, f"README L{lineno}: expected {table_pipes} pipes, got {pipes}"
            else:
                table_pipes = None


# ===================================================================
# 2. command_validation.py & validate_command_args.py CLI
# ===================================================================


class TestTier1CommandValidation:
    @pytest.mark.parametrize("cmd", TIER1_COMMANDS)
    def test_command_in_requirements_table(self, cmd: str):
        assert cmd in _COMMAND_REQUIREMENTS

    @pytest.mark.parametrize("cmd", SLICE_A_COMMANDS)
    def test_slice_a_requires_module(self, cmd: str):
        res = validate_command_args(cmd, {})
        assert res.ok is False
        assert any("module" in e.lower() for e in res.errors)

    @pytest.mark.parametrize("cmd", SLICE_A_COMMANDS)
    def test_slice_a_accepts_depth_with_valid_module(self, cmd: str, monkeypatch):
        from helpers.command_validation import CommandValidationResult

        def _fake_mod(module_name, workspace_root=None):
            r = CommandValidationResult()
            r.resolved["db_path"] = "fake.db"
            r.resolved["module_name"] = module_name
            return r

        monkeypatch.setattr("helpers.command_validation.validate_module", _fake_mod)
        res = validate_command_args(cmd, {"module": "avrt.dll", "depth": 4})
        assert res.ok is True, res.errors
        assert res.resolved["depth"] == 4

    @pytest.mark.parametrize("cmd", SLICE_D_COMMANDS)
    def test_slice_d_requires_no_module(self, cmd: str):
        res = validate_command_args(cmd, {})
        assert res.ok is True, res.errors
        assert res.warnings == []

    @pytest.mark.parametrize("cmd", SLICE_D_COMMANDS)
    def test_slice_d_cli_validate_succeeds(self, cmd: str):
        proc = subprocess.run(
            [sys.executable, str(VALIDATE_CLI), cmd, "--json"],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"
        assert data["ok"] is True
        assert data["command"] == cmd

    @pytest.mark.parametrize("cmd", SLICE_A_COMMANDS)
    def test_slice_a_cli_rejects_missing_module(self, cmd: str):
        proc = subprocess.run(
            [sys.executable, str(VALIDATE_CLI), cmd, "--json"],
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        # Structured error JSON is written on stderr or stdout depending on emit_error
        combined = (proc.stdout + "\n" + proc.stderr).lower()
        assert "module" in combined


# ===================================================================
# 3. Zero Dead Refs, Zero Private Leakage, Strict LF Hygiene
# ===================================================================


class TestTier1CommandHygieneAndReferences:
    @pytest.mark.parametrize("cmd", TIER1_COMMANDS)
    def test_strict_lf_and_no_bom(self, cmd: str):
        raw = (COMMANDS_DIR / f"{cmd}.md").read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"{cmd}.md has UTF-8 BOM"
        assert b"\r" not in raw, f"{cmd}.md contains CR (CRLF) bytes"

    @pytest.mark.parametrize("cmd", TIER1_COMMANDS)
    def test_zero_private_leaked_terms(self, cmd: str):
        text = (COMMANDS_DIR / f"{cmd}.md").read_text(encoding="utf-8")
        lowered = text.lower()
        leaks = [term for term in PRIVATE_LEAK_TERMS if term in lowered]
        # Also reject private slash commands /ai-scanner-* (while allowing rules/ai-scanner-orchestration.md)
        if re.search(r"(?<!rules)/ai-scanner-[a-z0-9-]+", text):
            leaks.append("/ai-scanner-*")
        assert not leaks, f"{cmd}.md contains private-only leaked terms: {leaks}"

    @pytest.mark.parametrize("cmd", TIER1_COMMANDS)
    def test_no_unregistered_slash_commands(self, cmd: str):
        valid_slashes = {"/" + k for k in _load_command_registry()}
        text = (COMMANDS_DIR / f"{cmd}.md").read_text(encoding="utf-8")
        bad = sorted(
            {
                m.group(1)
                for m in re.finditer(r"`(/[a-z][a-z0-9-]+)(?:\s|`)", text)
                if m.group(1) not in valid_slashes
            }
        )
        assert not bad, f"{cmd}.md references unregistered slash commands: {bad}"

    @pytest.mark.parametrize("cmd", TIER1_COMMANDS)
    def test_all_referenced_skills_agents_and_rules_registered_or_exist(self, cmd: str):
        cmd_reg = _load_command_registry()
        skill_reg = _load_skill_registry()
        agent_reg = _load_agent_registry()
        entry = cmd_reg[cmd]
        text = (COMMANDS_DIR / f"{cmd}.md").read_text(encoding="utf-8")

        # Directly invoked skills must be in command's skills_used and skills/registry.json
        for sk in sorted(set(re.findall(r"\.claude/skills/([a-z0-9-]+)/scripts/", text))):
            assert sk in entry["skills_used"], f"{cmd}.md invokes skill '{sk}' not in commands/registry.json"
            assert sk in skill_reg, f"{cmd}.md invokes skill '{sk}' not in skills/registry.json"

        # Every skills_used / agents_used entry in commands/registry.json must exist in registries
        for sk in entry["skills_used"]:
            assert sk in skill_reg, f"{cmd} lists unknown skill '{sk}'"
        for ag in entry["agents_used"]:
            assert ag in agent_reg, f"{cmd} lists unknown agent '{ag}'"

        # Every .claude/<dir>/<file> path (excluding template placeholder .claude/skills/.../script.py) must exist
        for rel in sorted(
            set(re.findall(r"\.claude/((?:skills|agents|helpers|hooks|rules|docs)/[A-Za-z0-9_./-]+(?:\.py|\.md|\.json))", text))
        ):
            if "..." in rel:
                continue
            assert (AGENT_DIR / rel).is_file(), f"{cmd}.md references missing file .claude/{rel}"
