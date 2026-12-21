"""Committed rules/*.md and .cursor/rules/*.mdc twins must preserve 3-runtime contracts.

Option 2 (Tailored ``rules/*.md`` vs ``.cursor/rules/*.mdc`` twins):
- **Global rules (``alwaysApply: true``, 9 pairs)**: ``rules/<stem>.md`` and
  ``.cursor/rules/<stem>.mdc`` are 100% byte-for-byte identical with single-line
  ``description:`` + ``alwaysApply: true`` (no ``paths:``, no ``globs:``).
- **Path/glob-scoped rules (``alwaysApply: false``, 2 pairs)**:
  - ``rules/<stem>.md`` carries single-line ``description:``, ``alwaysApply: false``,
    2-space-indented double-quoted YAML block-list ``paths:`` (required by Claude
    Code ``.claude/rules/*.md`` so scoped rules lazy-load on ``path_glob_match``
    instead of dumping into ``session_start``), and identical 2-space-indented
    double-quoted YAML block-list ``globs:`` (required by ``omp`` ``function us``
    which checks ``Array.isArray(n.globs)`` without splitting strings on commas).
  - ``.cursor/rules/<stem>.mdc`` carries matching single-line ``description:``,
    single-line comma-separated unquoted ``globs:`` (required by Cursor IDE
    ``[MDCViewZone]`` ``HDf`` + ``lhg`` as well as ``LocalCursorRulesService``
    ``Ga.mL`` + ``tv``), and ``alwaysApply: false``.
  - Markdown bodies after the closing ``---\\n`` fence are 100% byte-for-byte
    identical between ``rules/<stem>.md`` and ``.cursor/rules/<stem>.mdc``.

Pure-Python tests run unconditionally (including bare system Python without
``PyYAML``). When ``PyYAML`` is installed, an additional parity test cross-checks
``yaml.safe_load`` across both ``rules/*.md`` and ``.cursor/rules/*.mdc``.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "rules"
GITATTRIBUTES = REPO / ".gitattributes"
UTF8_BOM = b"\xef\xbb\xbf"

EXPECTED_GLOBAL_RULES = frozenset(
    {
        "agent-tool-guardrails",
        "ai-scanner-orchestration",
        "assembly-verify-security-constants",
        "cache-conventions",
        "coordinator-context-usage-discipline",
        "error-handling-convention",
        "grind-loop-protocol",
        "implementation-protocol",
        "json-output-convention",
        "missing-dependency-handling",
        "reachability-trap-taxonomy",
        "workspace-layout",
        "workspace-pattern",
    }
)
EXPECTED_GLOBBED_RULES = frozenset(
    {
        "call-discovery-convention",
        "module-role-verification",
        "premise-verification",
        "runtime-authoring-discipline",
        "script-invocation-guide",
        "self-improvement-protocol",
        "trigger-reachability-hard-gate",
    }
)
BLOCK_SCALAR_MARKERS = frozenset({">", ">-", ">+", "|", "|-", "|+"})

_QUOTED_INLINE_COMMENT_RE = re.compile(
    r'^\s*("(?:[^"\\]|\\.)*"|\'(?:[^\']|\'\')*\')\s+#'
)
_LEADING_QUOTE_RE = re.compile(r'^\s*["\']')
_UNQUOTED_COMMENT_RE = re.compile(r"\s#.*$")
_QUOTED_BLOCK_ITEM_RE = re.compile(r'^  - "([^"\r\n]+)"$')


def _mdc_dir() -> Path | None:
    for candidate in (REPO / ".cursor" / "rules", REPO.parent / ".cursor" / "rules"):
        if candidate.is_dir() and any(candidate.glob("*.mdc")):
            return candidate
    return None


MDC = _mdc_dir()


def _rule_md_files() -> list[Path]:
    return sorted(
        p for p in RULES.glob("*.md") if p.is_file() and p.name.lower() != "readme.md"
    )


def _rule_mdc_files(mdc_dir: Path) -> list[Path]:
    return sorted(p for p in mdc_dir.glob("*.mdc") if p.is_file())


# ---------------------------------------------------------------------------
# Faithful ports of Cursor, omp, and Claude Code frontmatter parsers
# ---------------------------------------------------------------------------


def _cursor_strip_inline_comment(value: str) -> str:
    """Port of ``i(e)`` / ``lTd(e)`` in Cursor's frontmatter parsers."""
    match = _QUOTED_INLINE_COMMENT_RE.match(value)
    if match is not None:
        return match.group(1)
    if _LEADING_QUOTE_RE.match(value):
        return value.strip()
    return _UNQUOTED_COMMENT_RE.sub("", value).strip()


def _ga_coerce_scalar(value: str) -> bool | str:
    """Port of ``c(e)`` in ``Ga.mL`` (``cursor-agent-exec/dist/main.js``)."""
    trimmed = value.strip()
    if trimmed == "true":
        return True
    if trimmed == "false":
        return False
    if (trimmed.startswith('"') and trimmed.endswith('"')) or (
        trimmed.startswith("'") and trimmed.endswith("'")
    ):
        return trimmed[1:-1]
    return trimmed


def cursor_parse_ga_ml(text: str) -> dict[str, object] | None:
    """Port of ``Ga.mL`` in ``cursor-agent-exec/dist/main.js``."""
    trimmed_start = text.lstrip()
    if not trimmed_start.startswith("---"):
        return None
    parts = [part for part in trimmed_start.split("---") if part]
    if len(parts) < 2:
        return None
    raw_fm = parts[0].strip()
    body = "---".join(parts[1:]).strip()
    frontmatter: dict[str, object] = {}
    meta_section: str | None = None
    list_key: str | None = None

    for raw_line in raw_fm.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if re.match(r"^\s*#", line):
            continue
        list_match = re.match(r"^\s+-\s+(.*)$", line)
        if list_match and list_key:
            item = _cursor_strip_inline_comment(list_match.group(1))
            if (item.startswith('"') and item.endswith('"')) or (
                item.startswith("'") and item.endswith("'")
            ):
                item = item[1:-1]
            target = frontmatter.get(list_key)
            if isinstance(target, list):
                target.append(item)
            continue
        indented = line.startswith("  ") or line.startswith("\t")
        if meta_section and indented:
            sub_line = line.strip()
            colon = sub_line.find(":")
            if colon == -1:
                continue
            sub_key = sub_line[:colon].strip()
            sub_raw = _cursor_strip_inline_comment(sub_line[colon + 1 :])
            sub_val = _ga_coerce_scalar(sub_raw)
            full_key = f"{meta_section}.{sub_key}"
            if sub_raw == "":
                frontmatter[full_key] = []
                list_key = full_key
            elif full_key in {
                "metadata.environments",
                "metadata.disabledEnvironments",
                "metadata.scopedTo",
            }:
                frontmatter[full_key] = [
                    seg.strip() for seg in str(sub_val).split(",") if seg.strip()
                ]
                list_key = None
            else:
                frontmatter[full_key] = sub_val
                list_key = None
            continue

        meta_section = None
        list_key = None
        colon = line.find(":")
        if colon == -1:
            continue
        key = line[:colon].strip()
        val_part = (
            line[colon + 1 :].strip()
            if key == "description"
            else _cursor_strip_inline_comment(line[colon + 1 :])
        )
        if val_part == "" and key == "metadata":
            meta_section = key
            continue
        if key == "globs" and val_part == "":
            frontmatter["globs"] = []
            list_key = "globs"
            continue
        coerced = _ga_coerce_scalar(val_part)
        if key in {
            "metadata.environments",
            "metadata.disabledEnvironments",
            "metadata.scopedTo",
        }:
            frontmatter[key] = [
                seg.strip() for seg in str(coerced).split(",") if seg.strip()
            ]
        else:
            frontmatter[key] = coerced

    return {
        "frontmatter": frontmatter,
        "rawFrontmatter": f"---\n{raw_fm}\n---",
        "body": body,
    }


def cursor_split_globs_tv(value: object) -> list[str] | None:
    """Port of ``tv(e)`` brace-aware glob splitter in ``cursor-agent-exec``."""
    if isinstance(value, str):
        out: list[str] = []
        start = 0
        depth = 0
        for idx, ch in enumerate(value):
            if ch == "{":
                depth += 1
            elif ch == "}" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                seg = value[start:idx].strip()
                if seg:
                    out.append(seg)
                start = idx + 1
        if depth > 0:
            for part in value[start:].split(","):
                seg = part.strip()
                if seg:
                    out.append(seg)
        else:
            tail = value[start:].strip()
            if tail:
                out.append(tail)
        return out if out else None
    if isinstance(value, list):
        out = [
            item.strip() for item in value if isinstance(item, str) and item.strip()
        ]
        return out if out else None
    return None


def cursor_rule_case_z(frontmatter: dict[str, object]) -> str:
    """Port of ``Z_(e)`` rule type classification in ``LocalCursorRulesService``."""
    if frontmatter.get("alwaysApply") is True:
        return "global"
    globs = cursor_split_globs_tv(frontmatter.get("globs"))
    if globs and len(globs) > 0:
        return "fileGlobbed"
    desc = frontmatter.get("description")
    if isinstance(desc, str) and desc.strip():
        return "agentFetched"
    return "manuallyAttached"


def cursor_is_root_global_rule(frontmatter: dict[str, object]) -> bool:
    """Port of ``getGlobalRules()`` filter: ``r.alwaysApply && (!r.globs || r.globs.length === 0)``."""
    globs = cursor_split_globs_tv(frontmatter.get("globs"))
    return frontmatter.get("alwaysApply") is True and not globs


def _ctd_unquote(value: str) -> str:
    """Port of ``cTd(e)`` in ``workbench.desktop.main.js``."""
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    return value


def cursor_parse_hdf(text: str) -> dict[str, object]:
    """Port of ``HDf(e)`` (``[MDCViewZone]``) in ``workbench.desktop.main.js``."""
    result: dict[str, object] = {
        "description": "",
        "globs": "",
        "alwaysApply": False,
    }
    in_fm = False
    for raw_line in text.split("\n"):
        stripped = raw_line.strip()
        if stripped == "---":
            if in_fm:
                break
            in_fm = True
            continue
        if not in_fm and stripped.startswith("alwaysApply:"):
            in_fm = True
        if not in_fm or not stripped or stripped.startswith("#"):
            continue
        colon = stripped.find(":")
        if colon == -1:
            continue
        key = stripped[:colon].strip()
        val = (
            stripped[colon + 1 :].strip()
            if key == "description"
            else _cursor_strip_inline_comment(stripped[colon + 1 :])
        )
        if key and val:
            if key == "alwaysApply":
                result["alwaysApply"] = val == "true"
            elif key in ("description", "globs"):
                result[key] = _ctd_unquote(val)
    return result


def cursor_viewzone_type(hdf_meta: dict[str, object]) -> str:
    """Port of ``GDf`` UI dropdown classification in ``workbench.desktop.main.js``."""
    if hdf_meta["alwaysApply"]:
        return "always"
    if hdf_meta["globs"]:
        return "auto"
    if hdf_meta["description"]:
        return "agent"
    return "manual"


def cursor_parse_lhg(text: str) -> dict[str, object]:
    """Port of ``lhg(e)`` (``convertLegacyAgentAppliedRules``) in ``workbench.desktop.main.js``."""
    result: dict[str, object] = {
        "description": "",
        "globs": "",
        "alwaysApply": False,
        "attachToBackgroundAgents": False,
        "metadata.environments": [],
        "metadata.disabledEnvironments": [],
    }
    fm_raw, _ = _split_canonical_frontmatter(text, "lhg")
    meta_section: str | None = None
    list_key: str | None = None
    for raw_line in fm_raw.split("\n"):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        list_match = re.match(r"^\s+-\s+(.*)$", raw_line)
        if list_match and list_key:
            item = list_match.group(1).strip()
            if (item.startswith('"') and item.endswith('"')) or (
                item.startswith("'") and item.endswith("'")
            ):
                item = item[1:-1]
            target = result.get(list_key)
            if isinstance(target, list):
                target.append(item)
            continue
        indented = raw_line.startswith("  ") or raw_line.startswith("\t")
        if meta_section and indented:
            colon = stripped.find(":")
            if colon == -1:
                continue
            sub_k = stripped[:colon].strip()
            sub_v = stripped[colon + 1 :].strip()
            full_k = f"{meta_section}.{sub_k}"
            if sub_v == "":
                if full_k in ("metadata.environments", "metadata.disabledEnvironments"):
                    result[full_k] = []
                    list_key = full_k
            elif full_k in ("metadata.environments", "metadata.disabledEnvironments"):
                result[full_k] = [s.strip() for s in sub_v.split(",") if s.strip()]
                list_key = None
            continue
        meta_section = None
        list_key = None
        colon = stripped.find(":")
        if colon == -1:
            continue
        key = stripped[:colon].strip()
        val = stripped[colon + 1 :].strip()
        if val == "" and key == "metadata":
            meta_section = key
            continue
        if key and val:
            if key in ("alwaysApply", "attachToBackgroundAgents"):
                result[key] = val == "true"
            elif key in ("description", "globs"):
                result[key] = val
    return result


def omp_rule_globs_us(raw_globs: object) -> list[str] | None:
    """Port of ``us()`` in ``omp.exe`` (``packages/coding-agent/src/discovery/helpers.ts``).

    ``omp`` does NOT split string ``globs`` on commas: ``typeof n.globs === "string"``
    is wrapped directly into a single-element list ``[n.globs]``.
    """
    if isinstance(raw_globs, list):
        return [item for item in raw_globs if isinstance(item, str)]
    if isinstance(raw_globs, str):
        return [raw_globs]
    return None


def claude_rule_paths_vjs(raw_paths: object) -> list[str] | None:
    """Port of ``Vjs(e)`` -> ``qco(e)`` -> ``Za(e)`` in ``claude.exe`` (v2.1.335)."""
    expanded: list[str] = []
    if isinstance(raw_paths, list):
        for elem in raw_paths:
            sub = cursor_split_globs_tv(elem)
            if sub:
                expanded.extend(sub)
    elif isinstance(raw_paths, str):
        sub = cursor_split_globs_tv(raw_paths)
        if sub:
            expanded.extend(sub)
    if not expanded:
        return None
    cleaned = [p[:-3] if p.endswith("/**") else p for p in expanded]
    cleaned = [p for p in cleaned if p]
    if not cleaned or all(p == "**" for p in cleaned):
        return None
    return cleaned


def _split_canonical_frontmatter(text: str, label: str) -> tuple[str, str]:
    """Verify strict ``---\\n...\\n---\\n`` delimiters and return ``(fm, body)``."""
    assert text.startswith("---\n"), f"{label}: must open with '---\\n'"
    closing = text.find("\n---\n", 4)
    assert closing != -1, f"{label}: missing closing '\\n---\\n' frontmatter fence"
    return text[4:closing], text[closing + 5 :]


def parse_option2_md_frontmatter(fm_raw: str, label: str) -> dict[str, object]:
    """Pure-Python strict parser for Option 2 ``rules/*.md`` frontmatter."""
    lines = fm_raw.split("\n")
    parsed: dict[str, object] = {}
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        assert line and not line.startswith((" ", "\t", "-")), (
            f"{label}: unexpected indented or blank frontmatter line {line!r}"
        )
        assert ":" in line, f"{label}: malformed frontmatter line {line!r}"
        key, raw_val = line.split(":", 1)
        assert key not in parsed, f"{label}: duplicate frontmatter key {key!r}"
        val = raw_val.strip()

        if key in ("paths", "globs"):
            assert val == "", (
                f"{label}: {key}: in rules/*.md must be a 2-space-indented YAML block list, got inline {val!r}"
            )
            items: list[str] = []
            idx += 1
            while idx < len(lines) and lines[idx].startswith("  - "):
                m = _QUOTED_BLOCK_ITEM_RE.match(lines[idx])
                assert m is not None, (
                    f"{label}: {key} block item must be double-quoted '  - \"...\"' "
                    f"(prevents YAML '*' alias errors), got {lines[idx]!r}"
                )
                item = m.group(1)
                assert item.strip() == item and item != "", (
                    f"{label}: invalid whitespace or empty glob in {lines[idx]!r}"
                )
                items.append(item)
                idx += 1
            assert len(items) >= 1, f"{label}: {key}: block list must be non-empty"
            parsed[key] = items
            continue

        if key == "alwaysApply":
            assert val in ("true", "false"), (
                f"{label}: alwaysApply must be literal true/false, got {val!r}"
            )
            parsed[key] = val == "true"
        elif key == "description":
            assert val and val not in BLOCK_SCALAR_MARKERS, (
                f"{label}: description must be single-line plain text, got {val!r}"
            )
            assert '"' not in val and "---" not in val, (
                f"{label}: description contains unsafe characters: {val!r}"
            )
            parsed[key] = val
        else:
            pytest.fail(f"{label}: unexpected frontmatter key {key!r}")
        idx += 1

    return parsed


# ---------------------------------------------------------------------------
# 1. Pure-Python Repository & 3-Runtime Parser Tests (no PyYAML required)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not GITATTRIBUTES.is_file(), reason="no .gitattributes in overlay")
def test_gitattributes_enforces_lf_for_rules_and_mdc_twins():
    raw = GITATTRIBUTES.read_bytes()
    assert not raw.startswith(UTF8_BOM), ".gitattributes must not have a UTF-8 BOM"
    assert b"\r" not in raw, ".gitattributes must use strict LF line endings"
    lines = {
        line.strip()
        for line in raw.decode("utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert "rules/*.md text eol=lf" in lines
    assert ".cursor/rules/*.mdc text eol=lf" in lines


@pytest.mark.skipif(
    MDC is None, reason="no .cursor/rules/*.mdc twins in overlay or extraction root"
)
def test_every_rule_has_valid_option2_twin_and_identical_body():
    assert MDC is not None
    md_files = _rule_md_files()
    mdc_files = _rule_mdc_files(MDC)
    assert len(md_files) == 20, f"expected 20 rules/*.md files, found {len(md_files)}"

    md_by_stem = {p.stem: p for p in md_files}
    mdc_by_stem = {p.stem: p for p in mdc_files}
    missing_twins = sorted(set(md_by_stem) - set(mdc_by_stem))
    orphan_twins = sorted(set(mdc_by_stem) - set(md_by_stem))
    assert not missing_twins, f"rules/*.md missing .cursor/rules/*.mdc twins: {missing_twins}"
    assert not orphan_twins, f"orphan .cursor/rules/*.mdc files without rules/*.md: {orphan_twins}"
    assert set(md_by_stem) == EXPECTED_GLOBAL_RULES | EXPECTED_GLOBBED_RULES

    observed_global: set[str] = set()
    observed_globbed: set[str] = set()

    for stem, md_path in sorted(md_by_stem.items()):
        mdc_path = mdc_by_stem[stem]
        md_bytes = md_path.read_bytes()
        mdc_bytes = mdc_path.read_bytes()

        for path, raw in ((md_path, md_bytes), (mdc_path, mdc_bytes)):
            assert not raw.startswith(UTF8_BOM), f"{path.name} must not have UTF-8 BOM"
            assert b"\r" not in raw, f"{path.name} must use strict LF (found CR byte)"
            assert raw.endswith(b"\n"), f"{path.name} must end with LF"

        md_text = md_bytes.decode("utf-8")
        mdc_text = mdc_bytes.decode("utf-8")

        md_fm_raw, md_body = _split_canonical_frontmatter(md_text, md_path.name)
        mdc_fm_raw, mdc_body = _split_canonical_frontmatter(mdc_text, mdc_path.name)

        assert md_body.strip(), f"{md_path.name}: markdown body must be non-empty"
        assert md_body == mdc_body, (
            f"rules/{stem}.md and .cursor/rules/{stem}.mdc must have 100% byte-identical markdown bodies"
        )

        # .mdc frontmatter must ALWAYS be single-line key: value entries for Cursor HDf & lhg
        for fm_line in mdc_fm_raw.split("\n"):
            assert fm_line and not fm_line.startswith((" ", "\t", "-")), (
                f"{mdc_path.name}: .mdc frontmatter must use single-line key: value entries, got {fm_line!r}"
            )

        md_fm = parse_option2_md_frontmatter(md_fm_raw, md_path.name)
        ga_mdc = cursor_parse_ga_ml(mdc_text)
        assert ga_mdc is not None, f"{mdc_path.name}: Ga.mL returned None"
        mdc_ga_fm = ga_mdc["frontmatter"]
        assert isinstance(mdc_ga_fm, dict)
        mdc_hdf_fm = cursor_parse_hdf(mdc_text)
        mdc_lhg_fm = cursor_parse_lhg(mdc_text)

        # Shared description & alwaysApply parity across .md and .mdc
        assert md_fm.get("description") == mdc_ga_fm.get("description") == mdc_hdf_fm.get("description") == mdc_lhg_fm.get("description")
        assert md_fm.get("alwaysApply") is mdc_ga_fm.get("alwaysApply") is mdc_hdf_fm.get("alwaysApply") is mdc_lhg_fm.get("alwaysApply")

        if md_fm["alwaysApply"] is True:
            observed_global.add(stem)
            assert md_bytes == mdc_bytes, (
                f"{stem}: alwaysApply: true pair must be 100% byte-for-byte identical"
            )
            assert set(md_fm) == {"description", "alwaysApply"}
            assert set(mdc_ga_fm) == {"description", "alwaysApply"}
            assert claude_rule_paths_vjs(md_fm.get("paths")) is None
            assert omp_rule_globs_us(md_fm.get("globs")) is None
            assert cursor_rule_case_z(mdc_ga_fm) == "global"
            assert cursor_is_root_global_rule(mdc_ga_fm) is True
            assert mdc_hdf_fm["globs"] == ""
            assert cursor_viewzone_type(mdc_hdf_fm) == "always"
            assert mdc_lhg_fm["globs"] == ""
        else:
            observed_globbed.add(stem)
            assert set(md_fm) == {"description", "alwaysApply", "paths", "globs"}
            assert set(mdc_ga_fm) == {"description", "globs", "alwaysApply"}

            md_paths = md_fm["paths"]
            md_globs = md_fm["globs"]
            assert isinstance(md_paths, list) and len(md_paths) >= 1
            assert md_paths == md_globs, f"{stem}: rules/{stem}.md paths and globs lists must match"

            # Claude Code & omp checks on rules/<stem>.md
            claude_globs = claude_rule_paths_vjs(md_paths)
            assert claude_globs is not None and len(claude_globs) == len(md_paths)
            assert omp_rule_globs_us(md_globs) == md_globs

            # Cursor checks on .cursor/rules/<stem>.mdc
            assert isinstance(mdc_ga_fm.get("globs"), str)
            ga_globs = cursor_split_globs_tv(mdc_ga_fm.get("globs"))
            hdf_globs = cursor_split_globs_tv(mdc_hdf_fm.get("globs"))
            lhg_globs = cursor_split_globs_tv(mdc_lhg_fm.get("globs"))
            assert ga_globs == hdf_globs == lhg_globs == md_globs, (
                f"{stem}: semantic globs mismatch across md ({md_globs!r}) and Cursor parsers ({ga_globs!r})"
            )
            for pattern in ga_globs:
                assert not pattern.startswith(('"', "'")) and not pattern.endswith(('"', "'")), (
                    f"{stem}: .mdc glob pattern must not retain quotes: {pattern!r}"
                )
            assert cursor_rule_case_z(mdc_ga_fm) == "fileGlobbed"
            assert cursor_is_root_global_rule(mdc_ga_fm) is False
            assert mdc_hdf_fm["globs"] != ""
            assert cursor_viewzone_type(mdc_hdf_fm) == "auto"
            assert mdc_lhg_fm["globs"] != ""

    assert observed_global == EXPECTED_GLOBAL_RULES
    assert observed_globbed == EXPECTED_GLOBBED_RULES


def test_cursor_and_omp_parser_ports_reproduce_known_frontmatter_hazards():
    # 1. Multi-line YAML list globs in .mdc: parsed by Ga.mL, dropped to "" by HDf and lhg!
    multiline_globs_doc = (
        "---\n"
        "description: File-scoped rule\n"
        "globs:\n"
        '  - "skills/*/scripts/*.py"\n'
        '  - "helpers/**/*.py"\n'
        "alwaysApply: false\n"
        "---\n\n# Body\n"
    )
    ga_multi = cursor_parse_ga_ml(multiline_globs_doc)
    assert ga_multi is not None
    assert cursor_split_globs_tv(ga_multi["frontmatter"]["globs"]) == [
        "skills/*/scripts/*.py",
        "helpers/**/*.py",
    ]
    hdf_multi = cursor_parse_hdf(multiline_globs_doc)
    assert hdf_multi["globs"] == ""
    assert cursor_viewzone_type(hdf_multi) == "agent"  # Fails to become "auto"!
    assert cursor_parse_lhg(multiline_globs_doc)["globs"] == ""

    # 2. Inline YAML flow array globs in .mdc: corrupted by Ga.mL + tv() into literal bracket tokens!
    inline_array_mdc = (
        "---\n"
        "description: Inline array hazard\n"
        'globs: ["skills/*/scripts/*.py", "helpers/**/*.py"]\n'
        "alwaysApply: false\n"
        "---\n\n# Body\n"
    )
    ga_inline = cursor_parse_ga_ml(inline_array_mdc)
    assert ga_inline is not None
    assert cursor_split_globs_tv(ga_inline["frontmatter"]["globs"]) == [
        '["skills/*/scripts/*.py"',
        '"helpers/**/*.py"]',
    ]

    # 3. Single-line comma-separated globs in omp: us() fails to split on commas!
    assert omp_rule_globs_us("skills/*/scripts/*.py, helpers/**/*.py") == [
        "skills/*/scripts/*.py, helpers/**/*.py"
    ]

    # 4. Missing paths: in Claude Code rules/*.md: Vjs returns None -> unconditional launch load!
    assert claude_rule_paths_vjs(None) is None

    # 5. Block scalar description (>-) parses literally as ">-" in both Cursor parsers
    folded_desc_doc = (
        "---\n"
        "description: >-\n"
        "  Multi-line folded description\n"
        "alwaysApply: true\n"
        "---\n\n# Body\n"
    )
    ga_folded = cursor_parse_ga_ml(folded_desc_doc)
    assert ga_folded is not None
    assert ga_folded["frontmatter"]["description"] == ">-"
    assert cursor_parse_hdf(folded_desc_doc)["description"] == ">-"

    # 6. Conflicting alwaysApply: true + globs is excluded by getGlobalRules()
    conflicting_global_doc = (
        "---\n"
        "description: Conflicting rule\n"
        "globs: skills/*/scripts/*.py\n"
        "alwaysApply: true\n"
        "---\n\n# Body\n"
    )
    ga_conflict = cursor_parse_ga_ml(conflicting_global_doc)
    assert ga_conflict is not None
    assert cursor_is_root_global_rule(ga_conflict["frontmatter"]) is False

    # 7. Brace-aware comma splitting in tv() keeps {c,cpp} intact
    assert cursor_split_globs_tv("src/**/*.{c,cpp}, include/*.h") == [
        "src/**/*.{c,cpp}",
        "include/*.h",
    ]


# ---------------------------------------------------------------------------
# 2. PyYAML Cross-Check Parity Test (skipped only when PyYAML is absent)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    MDC is None, reason="no .cursor/rules/*.mdc twins in overlay or extraction root"
)
def test_yaml_safe_load_parity_across_md_and_mdc_twins():
    yaml = pytest.importorskip("yaml")
    assert MDC is not None

    for md_path in _rule_md_files():
        stem = md_path.stem
        mdc_path = MDC / f"{stem}.mdc"

        md_text = md_path.read_bytes().decode("utf-8")
        mdc_text = mdc_path.read_bytes().decode("utf-8")
        md_fm_raw, md_body = _split_canonical_frontmatter(md_text, md_path.name)
        mdc_fm_raw, mdc_body = _split_canonical_frontmatter(mdc_text, mdc_path.name)
        assert md_body == mdc_body

        md_yaml = yaml.safe_load(md_fm_raw)
        mdc_yaml = yaml.safe_load(mdc_fm_raw)
        assert isinstance(md_yaml, dict), f"{stem}.md: yaml.safe_load did not return dict"
        assert isinstance(mdc_yaml, dict), f"{stem}.mdc: yaml.safe_load did not return dict"

        ga_parsed = cursor_parse_ga_ml(mdc_text)
        assert ga_parsed is not None
        ga_fm = ga_parsed["frontmatter"]
        assert isinstance(ga_fm, dict)
        hdf_fm = cursor_parse_hdf(mdc_text)

        assert md_yaml.get("description") == mdc_yaml.get("description") == ga_fm.get("description") == hdf_fm.get("description")
        assert md_yaml.get("alwaysApply") is mdc_yaml.get("alwaysApply") is ga_fm.get("alwaysApply") is hdf_fm.get("alwaysApply")

        if md_yaml["alwaysApply"]:
            assert set(md_yaml) == {"description", "alwaysApply"}
            assert md_yaml == mdc_yaml
        else:
            assert set(md_yaml) == {"description", "alwaysApply", "paths", "globs"}
            assert set(mdc_yaml) == {"description", "globs", "alwaysApply"}
            assert isinstance(md_yaml["paths"], list) and all(isinstance(x, str) for x in md_yaml["paths"])
            assert isinstance(md_yaml["globs"], list) and all(isinstance(x, str) for x in md_yaml["globs"])
            assert isinstance(mdc_yaml["globs"], str)
            mdc_split = cursor_split_globs_tv(mdc_yaml["globs"])
            assert md_yaml["paths"] == md_yaml["globs"] == mdc_split == cursor_split_globs_tv(ga_fm.get("globs"))
