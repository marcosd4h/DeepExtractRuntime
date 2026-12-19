"""Regression tests for command validation, command docs, registry sync, and README hygiene."""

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


def _load_command_registry() -> dict[str, dict]:
    return json.loads(COMMAND_REGISTRY_PATH.read_text(encoding="utf-8"))["commands"]


def _command_md_files() -> list[Path]:
    return sorted(
        p for p in COMMANDS_DIR.glob("*.md")
        if p.name != "README.md"
    )


# ===================================================================
# 1. command_validation.py fixes (Bug #20)
# ===================================================================


class TestCommandValidationFixes:
    @pytest.mark.parametrize("cmd", ["rpc", "com", "winrt"])
    def test_ipc_workspace_subcommand_is_moduleless(self, cmd: str):
        for key in ("mode", "subcommand", "action"):
            res = validate_command_args(cmd, {key: "workspace"})
            assert res.ok is True, f"{cmd} {key}=workspace failed: {res.errors}"

    def test_rpc_blast_radius_is_moduleless(self):
        res = validate_command_args("rpc", {"subcommand": "blast-radius"})
        assert res.ok is True, f"rpc blast-radius failed: {res.errors}"

    def test_xref_allows_moduleless_function(self):
        res = validate_command_args("xref", {"function": "AvSetMmThreadCharacteristicsW"})
        assert res.ok is True, f"moduleless xref failed: {res.errors}"

    def test_xref_still_requires_function(self):
        res = validate_command_args("xref", {})
        assert res.ok is False
        assert any("function" in e.lower() for e in res.errors)

    def test_removed_strings_command_absent_from_requirements(self):
        assert "strings" not in _COMMAND_REQUIREMENTS

    def test_every_registered_command_in_requirements(self):
        reg = _load_command_registry()
        missing = sorted(set(reg.keys()) - set(_COMMAND_REQUIREMENTS.keys()))
        assert not missing, f"Commands missing from _COMMAND_REQUIREMENTS: {missing}"

    def test_cli_moduleless_xref_succeeds(self):
        proc = subprocess.run(
            [
                sys.executable,
                str(VALIDATE_CLI),
                "xref",
                "--function",
                "AvSetMmThreadCharacteristicsW",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert data["status"] == "ok"
        assert data["ok"] is True


# ===================================================================
# 2. Broken CLI invocations & dead references (Bugs #10, #23, #26, #34)
# ===================================================================


class TestCommandDocsNoDeadRefs:
    def test_resolve_forwarders_invocations_always_pass_module_and_mode(self):
        """Every resolve_forwarders.py invocation in commands/*.md must include --module and (--all or --function)."""
        bad: list[str] = []
        for md in _command_md_files():
            text = md.read_text(encoding="utf-8")
            joined = re.sub(r"\\\r?\n\s*", " ", text)
            for m in re.finditer(r"resolve_forwarders\.py([^\n`]*)", joined):
                args = m.group(1)
                has_module = "--module" in args
                has_selector = ("--all" in args) or ("--function" in args)
                if not (has_module and has_selector):
                    bad.append(f"{md.name}: resolve_forwarders.py{args}")
        assert not bad, "Broken resolve_forwarders.py invocations:\n" + "\n".join(bad)

    def test_no_dead_script_or_command_or_flag_refs(self):
        files = _command_md_files() + [COMMANDS_README_PATH]
        errors: list[str] = []
        for path in files:
            text = path.read_text(encoding="utf-8")
            if "forward_trace.py" in text:
                errors.append(f"{path.name}: references dead script forward_trace.py")
            if "/data-flow-cross" in text:
                errors.append(f"{path.name}: references nonexistent command /data-flow-cross")
            if re.search(r"/taint[^\n`]*--cross-module", text) or re.search(
                r"`/taint`\s+with\s+`--cross-module`", text
            ):
                errors.append(f"{path.name}: references nonexistent --cross-module flag on /taint")
        assert not errors, "\n".join(errors)

    def test_no_unregistered_slash_commands_in_backticks(self):
        valid_slashes = {"/" + k for k in _load_command_registry()}
        bad: list[str] = []
        for md in _command_md_files():
            text = md.read_text(encoding="utf-8")
            for m in re.finditer(r"`(/[a-z][a-z0-9-]+)(?:\s|`)", text):
                sl = m.group(1)
                if sl not in valid_slashes:
                    bad.append(f"{md.name}: {sl}")
        assert not bad, "Unregistered slash commands referenced:\n" + "\n".join(bad)

    def test_copy_paste_companion_filenames_fixed(self):
        mem_text = (COMMANDS_DIR / "memory-scan.md").read_text(encoding="utf-8")
        taint_text = (COMMANDS_DIR / "taint.md").read_text(encoding="utf-8")
        assert "ai_logic_scan_" not in mem_text
        assert "ai_memory_scan_" in mem_text
        assert "ai_logic_scan_" not in taint_text
        assert "ai_taint_scan_" in taint_text

    def test_pipeline_yaml_paths_use_dot_claude_prefix_and_exist(self):
        for path in (COMMANDS_DIR / "pipeline.md", COMMANDS_README_PATH):
            text = path.read_text(encoding="utf-8")
            # No bare config/pipelines/*.yaml without .claude/ prefix
            bare = re.findall(r"(?<!\.claude/)config/pipelines/[a-z0-9_-]+\.yaml", text)
            assert not bare, f"{path.name} has unprefixed pipeline paths: {bare}"
            # Every .claude/config/pipelines/*.yaml path exists on disk
            for rel in re.findall(r"\.claude/(config/pipelines/[a-z0-9_-]+\.yaml)", text):
                assert (AGENT_DIR / rel).is_file(), f"{path.name} references missing {rel}"


# ===================================================================
# 3. commands/registry.json & commands/README.md sync (Bug #34)
# ===================================================================


class TestCommandRegistryAndReadmeSync:
    def test_directly_invoked_skills_and_agents_are_registered(self):
        reg = _load_command_registry()
        missing: list[str] = []
        for md in _command_md_files():
            cname = md.stem
            text = md.read_text(encoding="utf-8")
            entry = reg[cname]
            reg_skills = set(entry.get("skills_used", []))
            reg_agents = set(entry.get("agents_used", []))

            direct_skills = set(re.findall(r"\.claude/skills/([a-z0-9-]+)/scripts/", text))
            for s in sorted(direct_skills - reg_skills):
                missing.append(f"{cname}: missing skill '{s}' in commands/registry.json")

            direct_agents = set(re.findall(r"\.claude/agents/([a-z0-9-]+)/scripts/", text))
            for a in sorted(direct_agents - reg_agents):
                missing.append(f"{cname}: missing agent '{a}' in commands/registry.json")

        assert not missing, "\n".join(missing)

    def test_scanner_commands_register_subagents(self):
        reg = _load_command_registry()
        assert {"logic-scanner", "security-auditor"}.issubset(set(reg["ai-logical-bug-scan"]["agents_used"]))
        assert {"memory-corruption-scanner", "security-auditor"}.issubset(set(reg["memory-scan"]["agents_used"]))
        assert {"taint-scanner", "security-auditor"}.issubset(set(reg["taint"]["agents_used"]))
        assert {"security-auditor", "memory-corruption-scanner", "logic-scanner", "taint-scanner"}.issubset(
            set(reg["scan"]["agents_used"])
        )

    def test_readme_command_details_covers_all_28_commands(self):
        readme = COMMANDS_README_PATH.read_text(encoding="utf-8")
        reg = _load_command_registry()
        missing_details = [
            cmd for cmd in sorted(reg.keys())
            if f"### `/{cmd}`" not in readme
        ]
        assert not missing_details, f"Commands missing from README Command Details: {missing_details}"

    def test_readme_markdown_tables_have_consistent_column_counts(self):
        lines = COMMANDS_README_PATH.read_text(encoding="utf-8").splitlines()
        in_code = False
        table_pipes: int | None = None
        mismatches: list[str] = []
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
                elif pipes != table_pipes:
                    mismatches.append(f"L{lineno}: expected {table_pipes} pipes, got {pipes}: {stripped[:80]}")
            else:
                table_pipes = None
        assert not mismatches, "Misaligned Markdown table rows in commands/README.md:\n" + "\n".join(mismatches)

    def test_readme_mermaid_triage_node_labeled(self):
        readme = COMMANDS_README_PATH.read_text(encoding="utf-8")
        assert 'TR["/triage"]' in readme
