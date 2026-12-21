#!/usr/bin/env python3
"""Generate or update a workspace-root AGENTS.md from workspace contents.

Deterministically inspects any DeepExtractIDA workspace root (extracted_code/,
extracted_dbs/, docs/, reports/, work/findings/, tools/, idb_cache/) and
produces a concise, portable AGENTS.md guiding both the main agent and newly
spawned subagents.

Usage:
    python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --dry-run
    python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --write
    python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --check --json
    python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --workspace /path/to/ws --write --force
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from _common import (  # noqa: E402
    ErrorCode,
    WORKSPACE_ROOT,
    emit_error,
    emit_json,
    iter_module_dbs,
    iter_module_dirs,
    safe_parse_args,
    status_message,
)

GENERATED_MARKER = "<!-- GENERATED-BY: workspace-agents-md -->"
CUSTOM_START = "<!-- CUSTOM:START -->"
CUSTOM_END = "<!-- CUSTOM:END -->"

_STOCK_BOOTSTRAP_H2 = frozenset({
    "Runtime Bootstrap (REQUIRED)",
    "Install DeepExtract Runtime",
    "Runtime Update",
    "Master Instructions",
    "Quickstart by Agent Runtime",
    "Project Rules",
    "Workspace Data",
})

_CUSTOM_BLOCK_RE = re.compile(
    re.escape(CUSTOM_START) + r".*?" + re.escape(CUSTOM_END),
    re.DOTALL,
)


def _safe_rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _is_contained(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _is_stock_bootstrap_text(text: str) -> bool:
    if GENERATED_MARKER in text:
        return False
    h2: list[str] = []
    in_fence = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            continue
        if not in_fence and s.startswith("## "):
            h = s[3:].strip()
            if h:
                h2.append(h)
    return (
        "Runtime Bootstrap (REQUIRED)" in h2
        and bool(h2)
        and set(h2).issubset(_STOCK_BOOTSTRAP_H2)
    )


def _extract_custom_block(existing_text: str) -> str | None:
    match = _CUSTOM_BLOCK_RE.search(existing_text)
    return match.group(0) if match else None


def _scan_modules_summary(ws_root: Path) -> dict[str, Any]:
    code_dir = ws_root / "extracted_code"
    dbs_dir = ws_root / "extracted_dbs"
    mod_dirs = iter_module_dirs(code_dir, require_file_info=False) if code_dir.is_dir() else []
    db_files = iter_module_dbs(dbs_dir) if dbs_dir.is_dir() else []
    has_tracking_db = (dbs_dir / "analyzed_files.db").is_file()

    products: Counter[str] = Counter()
    versions: Counter[str] = Counter()
    extensions: Counter[str] = Counter()
    sample_modules: list[str] = []

    for mod in mod_dirs:
        fi_path = mod.path / "file_info.json"
        if not fi_path.is_file():
            continue
        try:
            with open(fi_path, "r", encoding="utf-8-sig") as fh:
                info = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(info, dict):
            continue
        basic = info.get("basic_file_info", {}) or {}
        ver = info.get("pe_version_info", {}) or {}
        fname = str(basic.get("file_name", "") or "").strip()
        if fname:
            if len(sample_modules) < 12:
                sample_modules.append(fname)
            ext = Path(fname).suffix.lower()
            if ext:
                extensions[ext] += 1
        prod = str(ver.get("product_name", "") or "").strip()
        if prod:
            products[prod] += 1
        fver = str(ver.get("file_version", "") or "").strip()
        if fver:
            versions[fver.split()[0]] += 1

    idb_dir = ws_root / "idb_cache"
    idb_count = (
        sum(1 for p in idb_dir.iterdir() if p.is_file() and p.suffix.lower() in {".i64", ".idb"})
        if idb_dir.is_dir()
        else 0
    )

    return {
        "module_dir_count": len(mod_dirs),
        "db_count": len(db_files),
        "has_tracking_db": has_tracking_db,
        "idb_count": idb_count,
        "top_products": [p for p, _ in products.most_common(3)],
        "top_versions": [v for v, _ in versions.most_common(3)],
        "extensions": dict(sorted(extensions.items())),
        "sample_modules": sorted(sample_modules),
    }


def _scan_docs(ws_root: Path) -> dict[str, Any]:
    docs_dir = ws_root / "docs"
    if not docs_dir.is_dir():
        return {"exists": False, "root_readme": None, "subdirs": [], "total_md": 0}

    root_readme = "docs/README.md" if (docs_dir / "README.md").is_file() else None
    subdirs: list[dict[str, Any]] = []
    total_md = 1 if root_readme else 0

    for child in sorted(docs_dir.iterdir(), key=lambda p: p.name.lower()):
        if child.is_symlink() and not _is_contained(child, ws_root):
            continue
        if child.is_dir():
            md_files = [
                p for p in child.rglob("*.md")
                if p.is_file() and _is_contained(p, ws_root)
            ]
            if not md_files:
                continue
            total_md += len(md_files)
            sub_readme = child / "README.md"
            subdirs.append({
                "path": _safe_rel(child, ws_root) + "/",
                "md_count": len(md_files),
                "readme": _safe_rel(sub_readme, ws_root) if sub_readme.is_file() else None,
            })
        elif child.is_file() and child.suffix.lower() == ".md" and child.name != "README.md":
            total_md += 1

    return {
        "exists": True,
        "root_readme": root_readme,
        "subdirs": subdirs,
        "total_md": total_md,
    }


def _scan_reports(ws_root: Path) -> dict[str, Any]:
    reports_dir = ws_root / "reports"
    if not reports_dir.is_dir():
        return {"exists": False, "entries": [], "total_entries": 0, "findings_json_count": 0}

    entries: list[dict[str, Any]] = []
    findings_json_count = 0
    for child in sorted(reports_dir.iterdir(), key=lambda p: p.name.lower()):
        if child.is_symlink() and not _is_contained(child, ws_root):
            continue
        if child.is_dir():
            md_n = sum(1 for p in child.rglob("*.md") if p.is_file())
            fj_n = sum(1 for p in child.rglob("*.findings.json") if p.is_file())
            findings_json_count += fj_n
            entries.append({
                "path": _safe_rel(child, ws_root) + "/",
                "md_count": md_n,
                "findings_json": fj_n,
            })
        elif child.is_file():
            if child.name.endswith(".findings.json"):
                findings_json_count += 1
            entries.append({
                "path": _safe_rel(child, ws_root),
                "md_count": 1 if child.suffix.lower() == ".md" else 0,
                "findings_json": 1 if child.name.endswith(".findings.json") else 0,
            })

    return {
        "exists": True,
        "entries": entries,
        "total_entries": len(entries),
        "findings_json_count": findings_json_count,
    }


def _scan_findings(ws_root: Path) -> dict[str, Any]:
    work_findings_dir = ws_root / "work" / "findings"
    work_finding_dirs = (
        sum(1 for p in work_findings_dir.iterdir() if p.is_dir())
        if work_findings_dir.is_dir()
        else 0
    )
    return {
        "work_findings_exists": work_findings_dir.is_dir(),
        "work_finding_dirs": work_finding_dirs,
    }


def _scan_tools(ws_root: Path) -> dict[str, Any]:
    tools_dir = ws_root / "tools"
    if not tools_dir.is_dir():
        return {
            "exists": False,
            "lookup_clis": [],
            "symbol_aliases": [],
            "headers": [],
            "ida_scripts": [],
            "windbg_scripts": [],
            "readmes": [],
        }

    lookup_clis: list[str] = []
    symbol_aliases: list[str] = []
    headers: list[str] = []
    ida_scripts: list[str] = []
    windbg_scripts: list[str] = []
    readmes: list[str] = []

    for p in sorted(tools_dir.rglob("*"), key=lambda x: x.as_posix().lower()):
        if not p.is_file() or p.is_symlink() or not _is_contained(p, ws_root):
            continue
        if "__pycache__" in p.parts:
            continue
        rel = _safe_rel(p, ws_root)
        name_l = p.name.lower()
        parts_l = [part.lower() for part in p.parts]
        if name_l == "readme.md":
            readmes.append(rel)
        elif name_l.endswith("_lookup.py") and "scripts" in parts_l:
            lookup_clis.append(rel)
        elif name_l == "symbol_aliases.json":
            symbol_aliases.append(rel)
        elif p.suffix.lower() == ".h" and "include" in parts_l:
            headers.append(rel)
        elif p.suffix.lower() == ".py" and "ida" in parts_l:
            ida_scripts.append(rel)
        elif p.suffix.lower() in {".js", ".wds"} and "windbg" in parts_l:
            windbg_scripts.append(rel)

    return {
        "exists": True,
        "lookup_clis": lookup_clis,
        "symbol_aliases": symbol_aliases,
        "headers": headers,
        "ida_scripts": ida_scripts,
        "windbg_scripts": windbg_scripts,
        "readmes": readmes,
    }


def scan_workspace(ws_root: Path) -> dict[str, Any]:
    """Collect a complete deterministic inventory of *ws_root*."""
    return {
        "workspace_name": ws_root.name,
        "modules": _scan_modules_summary(ws_root),
        "docs": _scan_docs(ws_root),
        "reports": _scan_reports(ws_root),
        "findings": _scan_findings(ws_root),
        "tools": _scan_tools(ws_root),
    }


def render_agents_md(
    inventory: dict[str, Any],
    *,
    existing_custom_block: str | None = None,
) -> str:
    """Render deterministic workspace-root AGENTS.md Markdown."""
    ws_name = inventory["workspace_name"]
    mods = inventory["modules"]
    docs = inventory["docs"]
    reports = inventory["reports"]
    findings = inventory["findings"]
    tools = inventory["tools"]

    lines: list[str] = [
        GENERATED_MARKER,
        f"# Workspace Context Guide: `{ws_name}`",
        "",
        "> **Runtime instructions**: Authoritative DeepExtract runtime rules, skills, "
        "commands, and helpers live in `.claude/AGENTS.md` (and `.claude/CLAUDE.md`). "
        "This root `AGENTS.md` indexes workspace-specific documentation, prior analysis "
        "reports, findings, and local tools for both coordinators and newly spawned subagents.",
        "",
        "## Subagent & Session Startup Guidance",
        "",
        "Read this file before starting deep module research, writing reports, or querying "
        "`extracted_dbs/` for facts that may already be documented here:",
        "",
        "- **Consult existing documentation first**: check the `docs/` indexes below before "
        "re-deriving architecture, wire protocols, object offsets, or status codes.",
        "- **Avoid duplicating prior work**: review existing scanner reports under `reports/` "
        "and tracked folders under `work/findings/` before launching new sweeps.",
        "- **Use workspace-local tools when available**: prefer `/lookup` (or the CLI listed "
        "under Workspace Tooling) and baseline headers/symbol aliases over ad-hoc DB scans.",
        "- **Refresh after workspace changes**: regenerate this file with `/build-agents-md` "
        "(custom notes inside `CUSTOM:START` / `CUSTOM:END` are preserved).",
        "",
        "## Workspace Inventory",
        "",
        "| Asset | Count / Status | Location |",
        "| --- | --- | --- |",
        f"| Extracted modules | {mods['module_dir_count']} module dir(s) | `extracted_code/` |",
        f"| Analysis DBs | {mods['db_count']} DB(s) (tracking DB: {'present' if mods['has_tracking_db'] else 'absent'}) | `extracted_dbs/` |",
        f"| Cached IDA databases | {mods['idb_count']} `.i64`/`.idb` file(s) | `idb_cache/` |",
        f"| Documentation files | {docs['total_md']} `.md` file(s) | `docs/` |",
        f"| Report entries | {reports['total_entries']} item(s) ({reports['findings_json_count']} `.findings.json`) | `reports/` |",
    ]
    if findings["work_findings_exists"]:
        lines.append(
            f"| Tracked findings | {findings['work_finding_dirs']} `work/findings/` dir(s) | `work/findings/` |"
        )
    if mods["top_products"] or mods["top_versions"]:
        lines.append("")
        meta_parts: list[str] = []
        if mods["top_products"]:
            meta_parts.append(f"**Observed product(s)**: {', '.join(f'`{p}`' for p in mods['top_products'])}")
        if mods["top_versions"]:
            meta_parts.append(f"**Observed build(s)**: {', '.join(f'`{v}`' for v in mods['top_versions'])}")
        if mods["extensions"]:
            ext_str = ", ".join(f"`{k}` ({v})" for k, v in mods["extensions"].items())
            meta_parts.append(f"**Binary types**: {ext_str}")
        lines.append(" | ".join(meta_parts))

    if docs["exists"] and (docs["root_readme"] or docs["subdirs"]):
        lines.extend(["", "## Technical Documentation (`docs/`)", ""])
        if docs["root_readme"]:
            lines.append(f"- **Master Index**: `{docs['root_readme']}`")
        if docs["subdirs"]:
            lines.extend([
                "",
                "| Folder | Markdown Files | Index |",
                "| --- | ---: | --- |",
            ])
            for sd in docs["subdirs"]:
                idx = f"`{sd['readme']}`" if sd["readme"] else "--"
                lines.append(f"| `{sd['path']}` | {sd['md_count']} | {idx} |")

    if reports["exists"] and reports["entries"]:
        lines.extend(["", "## Prior Reports & AI Scanner Runs (`reports/`)", ""])
        lines.append(
            f"Found **{reports['total_entries']}** top-level entries under `reports/` "
            f"({reports['findings_json_count']} `.findings.json` artifact(s)). "
            "Use `/workflow-artifacts` or inspect these directories before re-scanning:"
        )
        lines.append("")
        shown = reports["entries"][:25]
        for entry in shown:
            extra = []
            if entry["md_count"]:
                extra.append(f"{entry['md_count']} `.md`")
            if entry["findings_json"]:
                extra.append(f"{entry['findings_json']} `.findings.json`")
            suffix = f" ({', '.join(extra)})" if extra else ""
            lines.append(f"- `{entry['path']}`{suffix}")
        if len(reports["entries"]) > len(shown):
            lines.append(f"- ... and {len(reports['entries']) - len(shown)} more entries in `reports/`")

    if findings["work_findings_exists"]:
        lines.extend(["", "## Tracked Findings", ""])
        lines.append(f"- `work/findings/` ({findings['work_finding_dirs']} finding dir(s))")

    has_any_tool = any(
        tools[k] for k in ("lookup_clis", "symbol_aliases", "headers", "ida_scripts", "windbg_scripts", "readmes")
    )
    if tools["exists"] and has_any_tool:
        lines.extend(["", "## Workspace Tooling (`tools/`)", ""])
        for r in tools["readmes"]:
            lines.append(f"- **Tooling Index**: `{r}`")
        for cli in tools["lookup_clis"]:
            lines.append(f"- **Offline Lookup CLI** (invocable via `/lookup`): `{cli}`")
        for sa in tools["symbol_aliases"]:
            lines.append(f"- **External Symbol Aliases** (auto-loaded read-only by `helpers.symbol_aliases`): `{sa}`")
        if tools["headers"]:
            hdr_list = ", ".join(f"`{h}`" for h in tools["headers"][:10])
            lines.append(f"- **Baseline C Headers** (usable with `reconstruct-types --discover-baseline-headers`): {hdr_list}")
        if tools["ida_scripts"]:
            ida_list = ", ".join(f"`{s}`" for s in tools["ida_scripts"][:10])
            lines.append(f"- **IDAPython Annotation Scripts**: {ida_list}")
        if tools["windbg_scripts"]:
            dbg_list = ", ".join(f"`{s}`" for s in tools["windbg_scripts"][:10])
            lines.append(f"- **Read-Only WinDbg/KD Scripts**: {dbg_list}")

    lines.extend(["", "## Workspace Notes", ""])
    if existing_custom_block:
        lines.append(existing_custom_block)
    else:
        lines.extend([
            CUSTOM_START,
            "<!-- Add persistent workspace-specific notes below; preserved by /build-agents-md -->",
            CUSTOM_END,
        ])
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build or check a workspace-root AGENTS.md from workspace contents.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Render AGENTS.md to stdout without writing.")
    mode.add_argument("--write", action="store_true", help="Write AGENTS.md to disk (refuses unmanaged overwrite without --force).")
    mode.add_argument("--check", action="store_true", help="Exit 0 if AGENTS.md matches rendered content, else exit 1.")
    parser.add_argument("--force", action="store_true", help="Allow overwriting a hand-authored (unmanaged) AGENTS.md.")
    parser.add_argument("--workspace", metavar="PATH", default=None, help="Workspace root path (default: auto-detected).")
    parser.add_argument("--output", metavar="PATH", default=None, help="Output file path (default: <workspace>/AGENTS.md).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = safe_parse_args(parser)

    ws_root = Path(args.workspace).resolve() if args.workspace else WORKSPACE_ROOT.resolve()
    if not ws_root.is_dir():
        emit_error(f"Workspace root not found: {ws_root}", ErrorCode.NOT_FOUND)

    out_path = Path(args.output).resolve() if args.output else (ws_root / "AGENTS.md")
    existing_text: str | None = None
    existing_kind = "absent"
    if out_path.exists():
        if not out_path.is_file():
            emit_error(f"Target path is not a regular file: {out_path}", ErrorCode.INVALID_ARGS)
        try:
            existing_text = out_path.read_text(encoding="utf-8-sig")
        except OSError as exc:
            emit_error(f"Failed to read existing {out_path}: {exc}", ErrorCode.UNKNOWN)
        if GENERATED_MARKER in existing_text:
            existing_kind = "managed"
        elif _is_stock_bootstrap_text(existing_text):
            existing_kind = "stock_bootstrap"
        else:
            existing_kind = "hand_authored"

    status_message(f"Scanning workspace {ws_root.name} for AGENTS.md inventory...")
    inventory = scan_workspace(ws_root)
    custom_block = _extract_custom_block(existing_text) if existing_text else None
    rendered = render_agents_md(inventory, existing_custom_block=custom_block)

    if args.check:
        up_to_date = existing_text is not None and existing_text.replace("\r\n", "\n") == rendered
        payload = {
            "status": "ok" if up_to_date else "error",
            "up_to_date": up_to_date,
            "output_path": str(out_path),
            "existing_kind": existing_kind,
            "inventory": inventory,
        }
        if args.as_json:
            emit_json(payload)
        else:
            print("AGENTS.md is up to date." if up_to_date else f"AGENTS.md is missing or out of date ({existing_kind}).")
        return 0 if up_to_date else 1

    if args.write:
        if existing_kind == "hand_authored" and not args.force:
            emit_error(
                f"Refusing to overwrite hand-authored {out_path} without --force "
                f"(missing '{GENERATED_MARKER}' marker).",
                ErrorCode.INVALID_ARGS,
            )
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(rendered)
        except OSError as exc:
            emit_error(f"Failed to write {out_path}: {exc}", ErrorCode.UNKNOWN)

        payload = {
            "status": "ok",
            "written": True,
            "output_path": str(out_path),
            "previous_kind": existing_kind,
            "preserved_custom_block": custom_block is not None,
            "bytes_written": len(rendered.encode("utf-8")),
            "inventory": inventory,
        }
        if args.as_json:
            emit_json(payload)
        else:
            print(f"Wrote {out_path} ({payload['bytes_written']} bytes; previous={existing_kind}).")
        return 0

    # Default / --dry-run
    if args.as_json:
        emit_json({
            "status": "ok",
            "written": False,
            "output_path": str(out_path),
            "existing_kind": existing_kind,
            "inventory": inventory,
            "content": rendered,
        })
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
