"""Verification suite for the 9 upstreamed Tier-1 RE & engineering discipline rules.

Verifies:
1. All 9 new rules exist in ``.claude/rules/`` (20 total rules).
2. All 20/20 ``.mdc`` twins exist and are 100% byte-identical between
   ``.claude/.cursor/rules/`` and root ``.cursor/rules/``.
3. Strict LF line endings (0 CR bytes) and no UTF-8 BOM across all 20 ``.md``
   and 40 ``.mdc`` files.
4. Zero private-only leaked terms (MSRC, BugOracle, bounty, Proxmox, Hyper-V,
   VMBus, private scanners/PoC workflows) in any of the 9 newly ported rules.
5. ``.claude/AGENTS.md`` and ``.claude/CLAUDE.md`` remain byte-identical LF.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_AGENT_DIR = Path(__file__).resolve().parent.parent
_WS_ROOT = _AGENT_DIR.parent
_RULES_DIR = _AGENT_DIR / "rules"
_BUNDLED_MDC_DIR = _AGENT_DIR / ".cursor" / "rules"
_ROOT_MDC_DIR = _WS_ROOT / ".cursor" / "rules"

NEW_TIER1_RULES = (
    "implementation-protocol",
    "runtime-authoring-discipline",
    "assembly-verify-security-constants",
    "premise-verification",
    "module-role-verification",
    "reachability-trap-taxonomy",
    "trigger-reachability-hard-gate",
    "coordinator-context-usage-discipline",
    "self-improvement-protocol",
)

# Private-only tokens that must NEVER leak into the public DeepExtractRuntime rules
PRIVATE_LEAK_PATTERNS = (
    r"bug[-_]oracle",
    r"\bmsrc[-_]",
    r"\bbounty[-_/]",
    r"portal_submission",
    r"\bproxmox\b",
    r"hyper[- ]?v\b",
    r"\bvmbus\b",
    r"exploit-development",
    r"poc-(?:developer|generator|validator)",
    r"\b(?:build|create)-poc\b",
    r"\bdos-scanner\b",
    r"\bfreeform-scanner\b",
    r"/ai-scanner-",
    r"\bhermes\b",
    r"\bwesp_insider\b",
    r"\blearnings_store\b",
    r"\brecord_subagent_response\b",
    r"\bvalidate_scanner_run\b",
    r"\bbug_class_cognition\b",
    r"\bpremise_evidence\b",
)


class TestTier1RulesUpstreaming:
    def test_all_9_new_rules_exist_and_total_is_20(self):
        md_stems = sorted(
            p.stem for p in _RULES_DIR.glob("*.md") if p.is_file() and p.name.lower() != "readme.md"
        )
        assert len(md_stems) == 20, f"Expected 20 rules, found {len(md_stems)}: {md_stems}"
        for stem in NEW_TIER1_RULES:
            assert stem in md_stems, f"Missing new Tier-1 rule: {stem}.md"

    def test_all_20_mdc_twins_exist_and_match_in_bundled_and_root_cursor(self):
        md_stems = sorted(
            p.stem for p in _RULES_DIR.glob("*.md") if p.is_file() and p.name.lower() != "readme.md"
        )
        bundled_stems = sorted(p.stem for p in _BUNDLED_MDC_DIR.glob("*.mdc") if p.is_file())
        assert bundled_stems == md_stems

        if _ROOT_MDC_DIR.is_dir():
            root_stems = sorted(p.stem for p in _ROOT_MDC_DIR.glob("*.mdc") if p.is_file())
            assert root_stems == md_stems
            for stem in md_stems:
                b_bytes = (_BUNDLED_MDC_DIR / f"{stem}.mdc").read_bytes()
                r_bytes = (_ROOT_MDC_DIR / f"{stem}.mdc").read_bytes()
                assert b_bytes == r_bytes, f"Root .cursor/rules/{stem}.mdc out of sync with bundled twin"

    def test_strict_lf_and_no_bom_across_all_rules_and_twins(self):
        dirs = [_RULES_DIR, _BUNDLED_MDC_DIR]
        if _ROOT_MDC_DIR.is_dir():
            dirs.append(_ROOT_MDC_DIR)
        for d in dirs:
            for f in sorted(d.iterdir()):
                if not f.is_file() or f.suffix not in (".md", ".mdc"):
                    continue
                raw = f.read_bytes()
                assert not raw.startswith(b"\xef\xbb\xbf"), f"{f} has UTF-8 BOM"
                assert b"\r" not in raw, f"{f} contains CR/CRLF bytes"
                assert raw.endswith(b"\n"), f"{f} missing trailing LF"

    @pytest.mark.parametrize("stem", NEW_TIER1_RULES)
    def test_zero_private_only_leaked_references(self, stem: str):
        md_text = (_RULES_DIR / f"{stem}.md").read_text(encoding="utf-8")
        mdc_text = (_BUNDLED_MDC_DIR / f"{stem}.mdc").read_text(encoding="utf-8")
        for label, text in ((f"{stem}.md", md_text), (f"{stem}.mdc", mdc_text)):
            for pat in PRIVATE_LEAK_PATTERNS:
                match = re.search(pat, text, flags=re.IGNORECASE)
                assert match is None, (
                    f"{label} contains private-only leaked reference matching {pat!r}: {match.group(0)!r}"
                )

    def test_agents_md_and_claude_md_byte_identical_lf(self):
        agents_bytes = (_AGENT_DIR / "AGENTS.md").read_bytes()
        claude_bytes = (_AGENT_DIR / "CLAUDE.md").read_bytes()
        assert agents_bytes == claude_bytes
        assert not agents_bytes.startswith(b"\xef\xbb\xbf")
        assert b"\r" not in agents_bytes
