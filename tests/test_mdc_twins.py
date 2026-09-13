"""Committed .cursor/rules/*.mdc twins must preserve frontmatter contracts."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "rules"
MDC = REPO / ".cursor" / "rules"


def _split_frontmatter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        raise AssertionError("missing frontmatter")
    parts = text.split("---", 2)
    if len(parts) < 3:
        raise AssertionError("unclosed frontmatter")
    meta = yaml.safe_load(parts[1]) or {}
    body = parts[2]
    return meta, body


def test_every_rule_has_mdc_twin():
    md_files = sorted(p for p in RULES.glob("*.md"))
    assert md_files
    for md in md_files:
        twin = MDC / f"{md.stem}.mdc"
        assert twin.is_file(), f"missing {twin}"
        md_meta, md_body = _split_frontmatter(md.read_text(encoding="utf-8"))
        mdc_meta, mdc_body = _split_frontmatter(twin.read_text(encoding="utf-8"))
        assert md_meta.get("alwaysApply") == mdc_meta.get("alwaysApply"), md.name
        assert md_meta.get("description") == mdc_meta.get("description"), md.name
        assert md_body == mdc_body, md.name
        if "globs" in md_meta:
            assert "globs" in mdc_meta
            for g in md_meta["globs"]:
                assert g in mdc_meta["globs"]
        else:
            assert "globs" not in mdc_meta, f"{md.name} is alwaysApply-only; twin must omit globs"
