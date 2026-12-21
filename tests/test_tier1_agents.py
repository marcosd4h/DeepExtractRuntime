"""Tests for Tier-1 upstreamed auditor agents (Slice A) and scanner prompt wiring (Slice C).

Verifies:
- All 12 registered public agents exist with prompt files and _common.py stubs
- Direct execution of all 12 agents/*/scripts/_common.py without PYTHONPATH
- agents/registry.json and agents/README.md sync (12 agents)
- YAML frontmatter and guardrails compliance across all 12 agent definitions
- Slice C verification helper & RE rule wiring in logic/memory/taint scanners
- Zero private-only leaked terms across all new/updated agent files
- Strict LF line endings and no UTF-8 BOM on all new/updated agent files
- All .claude/skills/.../*.py paths cited in the 4 Slice A auditor definitions exist on disk
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

AGENT_ROOT = Path(__file__).resolve().parents[1]
AGENTS_DIR = AGENT_ROOT / "agents"
SKILLS_DIR = AGENT_ROOT / "skills"

EXPECTED_PUBLIC_AGENTS = (
    "re-analyst",
    "triage-coordinator",
    "code-lifter",
    "type-reconstructor",
    "security-auditor",
    "memory-corruption-scanner",
    "logic-scanner",
    "taint-scanner",
    "com-auditor",
    "rpc-auditor",
    "winrt-auditor",
    "dispatch-auditor",
)

SLICE_A_AUDITORS = (
    "com-auditor",
    "rpc-auditor",
    "winrt-auditor",
    "dispatch-auditor",
)

SLICE_C_SCANNERS = (
    "logic-scanner",
    "memory-corruption-scanner",
    "taint-scanner",
)

SLICE_C_REQUIRED_HELPERS = (
    ".claude/helpers/assembly_citation.py",
    ".claude/helpers/data_flow_tracer.py",
    ".claude/helpers/field_lifecycle_tracer.py",
    ".claude/helpers/write_large_file.py",
    ".claude/helpers/scratchpad.py",
)

SLICE_C_REQUIRED_RULES = (
    "assembly-verify-security-constants.md",
    "premise-verification.md",
    "reachability-trap-taxonomy.md",
    "trigger-reachability-hard-gate.md",
)

FORBIDDEN_PRIVATE_PATTERNS = (
    r"bug-oracle",
    r"msrc-",
    r"bounty_program",
    r"bounty-",
    r"proxmox",
    r"hyperv",
    r"vmbus",
    r"exploit-development",
    r"poc-generator",
    r"poc-developer",
    r"poc-validator",
    r"dos-scanner",
    r"freeform-scanner",
    r"/ai-scanner-",
    r"wesp_insider",
    r"ai-scanner-orchestration-detail",
    r"exploitation_chains_reference",
    r"cross_invocation_analyzer",
    r"\bpython3\b",
)

OWNED_AGENT_FILES = (
    AGENTS_DIR / "registry.json",
    AGENTS_DIR / "README.md",
    *(AGENTS_DIR / f"{name}.md" for name in SLICE_A_AUDITORS),
    *(AGENTS_DIR / name / "scripts" / "_common.py" for name in SLICE_A_AUDITORS),
    *(AGENTS_DIR / f"{name}.md" for name in SLICE_C_SCANNERS),
)


class TestPublicAgentRegistryAndBootstrap:
    """All 12 public agents are registered, documented, and bootstrap cleanly."""

    def test_registry_has_all_12_public_agents(self):
        data = json.loads((AGENTS_DIR / "registry.json").read_text(encoding="utf-8"))
        agents = data["agents"]
        assert set(agents.keys()) == set(EXPECTED_PUBLIC_AGENTS)
        assert len(agents) == 12

        assert "com-security-audit" in agents["com-auditor"]["skills_used"]
        assert "rpc-security-audit" in agents["rpc-auditor"]["skills_used"]
        assert "winrt-security-audit" in agents["winrt-auditor"]["skills_used"]
        assert "dispatch-table-audit" in agents["dispatch-auditor"]["skills_used"]

    def test_readme_documents_all_12_agents(self):
        readme = (AGENTS_DIR / "README.md").read_text(encoding="utf-8")
        assert "currently defines 12 subagents" in readme
        for name in EXPECTED_PUBLIC_AGENTS:
            assert f"### {name}" in readme, f"Missing ### {name} section in agents/README.md"
            assert f"{name}.md" in readme, f"Missing {name}.md in agents/README.md"

    @pytest.mark.parametrize("agent_name", EXPECTED_PUBLIC_AGENTS)
    def test_agent_common_runs_directly_without_pythonpath(self, agent_name: str):
        common_path = AGENTS_DIR / agent_name / "scripts" / "_common.py"
        assert common_path.is_file(), f"Missing {common_path}"
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        res = subprocess.run(
            [sys.executable, str(common_path)],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        assert res.returncode == 0, f"{agent_name}/scripts/_common.py failed: {res.stderr}"

    @pytest.mark.parametrize("agent_name", EXPECTED_PUBLIC_AGENTS)
    def test_agent_frontmatter_valid(self, agent_name: str):
        md_path = AGENTS_DIR / f"{agent_name}.md"
        assert md_path.is_file(), f"Missing {md_path}"
        text = md_path.read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"{agent_name}.md missing YAML frontmatter"
        end = text.find("\n---\n", 4)
        assert end != -1, f"{agent_name}.md missing closing YAML frontmatter"
        frontmatter = text[4:end]
        assert re.search(rf"^name:\s*{re.escape(agent_name)}\s*$", frontmatter, re.MULTILINE), (
            f"{agent_name}.md frontmatter name mismatch"
        )
        assert "description:" in frontmatter


class TestSliceCScannerPromptWiring:
    """Scanner prompts cleanly wire Slice C verification tools and RE rules."""

    @pytest.mark.parametrize("scanner_name", SLICE_C_SCANNERS)
    def test_scanner_wires_all_slice_c_helpers_and_rules(self, scanner_name: str):
        text = (AGENTS_DIR / f"{scanner_name}.md").read_text(encoding="utf-8")
        for helper_ref in SLICE_C_REQUIRED_HELPERS:
            assert helper_ref in text, f"{scanner_name}.md missing helper reference {helper_ref}"
        for rule_ref in SLICE_C_REQUIRED_RULES:
            assert rule_ref in text, f"{scanner_name}.md missing rule reference {rule_ref}"

    def test_scanners_preserve_public_commands(self):
        assert "/ai-logical-bug-scan" in (AGENTS_DIR / "logic-scanner.md").read_text(encoding="utf-8")
        assert "/memory-scan" in (AGENTS_DIR / "memory-corruption-scanner.md").read_text(encoding="utf-8")
        taint_text = (AGENTS_DIR / "taint-scanner.md").read_text(encoding="utf-8")
        assert "/taint" in taint_text
        assert "--with-code --json" in taint_text


class TestZeroPrivateLeakageAndHygiene:
    """No private-only leakage, strict LF, no BOM, and valid cited scripts."""

    @pytest.mark.parametrize(
        "file_path",
        OWNED_AGENT_FILES,
        ids=lambda p: str(p.relative_to(AGENT_ROOT)).replace("\\", "/"),
    )
    def test_zero_private_leakage(self, file_path: Path):
        text = file_path.read_text(encoding="utf-8")
        hits = []
        for pattern in FORBIDDEN_PRIVATE_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                hits.append(pattern)
        assert not hits, f"Private-only references found in {file_path}: {hits}"

    @pytest.mark.parametrize(
        "file_path",
        OWNED_AGENT_FILES,
        ids=lambda p: str(p.relative_to(AGENT_ROOT)).replace("\\", "/"),
    )
    def test_strict_lf_and_no_bom(self, file_path: Path):
        raw = file_path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM present in {file_path}"
        assert b"\r" not in raw, f"CR bytes present in {file_path}"

    @pytest.mark.parametrize("auditor_name", SLICE_A_AUDITORS)
    def test_auditor_cited_skill_scripts_exist(self, auditor_name: str):
        text = (AGENTS_DIR / f"{auditor_name}.md").read_text(encoding="utf-8")
        cited = sorted(set(re.findall(r"\.claude/(skills/[a-z0-9_-]+/scripts/[a-z0-9_]+\.py)", text)))
        assert cited, f"No skill scripts cited in {auditor_name}.md"
        missing = [rel for rel in cited if not (AGENT_ROOT / rel).is_file()]
        assert not missing, f"{auditor_name}.md cites missing skill scripts: {missing}"

    def test_slice_c_referenced_helpers_and_rules_exist_on_disk(self):
        missing_helpers = [
            ref for ref in SLICE_C_REQUIRED_HELPERS
            if not (AGENT_ROOT / ref.removeprefix(".claude/")).is_file()
        ]
        assert not missing_helpers, f"Missing Slice C helpers on disk: {missing_helpers}"

        missing_rules = [
            rule for rule in SLICE_C_REQUIRED_RULES
            if not (AGENT_ROOT / "rules" / rule).is_file()
        ]
        assert not missing_rules, f"Missing Slice C rules on disk: {missing_rules}"
