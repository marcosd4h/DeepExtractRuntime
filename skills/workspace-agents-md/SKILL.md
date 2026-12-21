---
name: workspace-agents-md
description: Generate or refresh a workspace-root AGENTS.md guide summarizing workspace-specific docs, prior analysis reports, AI scanner runs, tracked findings, and local tools so coordinators and spawned subagents inherit workspace context automatically. Use when setting up or updating a workspace context guide via /build-agents-md.
cacheable: false
depends_on: []
---

# Workspace AGENTS.md Builder

## Purpose

Deterministically scans any DeepExtractIDA workspace root (`extracted_code/`, `extracted_dbs/`, `docs/`, `reports/`, `work/findings/`, `tools/`, `idb_cache/`) and writes a compact `<workspace_root>/AGENTS.md` file.

At session start, `.claude/hooks/inject-module-context.py` detects `<workspace_root>/AGENTS.md` (distinguishing enriched workspace guides from stock `-EnableAI` bootstrap files) and directs both the coordinator and newly spawned subagents to read it before repeating work.

## When to Use

- Onboarding a workspace that has accumulated `docs/`, `reports/`, `work/findings/`, or `tools/`
- Refreshing `<workspace_root>/AGENTS.md` after adding new documentation suites, scanner reports, or local RE tools
- Checking whether `<workspace_root>/AGENTS.md` is stale (`--check`)

## When NOT to Use

- Editing shared runtime instructions -- edit `.claude/AGENTS.md` / `.claude/CLAUDE.md` directly
- Searching individual scanner reports -- use **workflow-artifacts**

## Utility Scripts

Scripts live in `.claude/skills/workspace-agents-md/scripts/` (`_common.py` for workspace bootstrap and `build_agents_md.py` for inventory scanning and rendering).

```bash
# Preview generated AGENTS.md without modifying disk
python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --dry-run

# Write or refresh <workspace_root>/AGENTS.md (preserves CUSTOM:START..CUSTOM:END block)
python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --write --json

# Check whether AGENTS.md is up to date (exit 0 = current, exit 1 = missing/stale)
python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --check --json

# Overwrite an existing hand-authored AGENTS.md explicitly
python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --write --force
```

## Safety & Overwrite Protection

- Generated files carry `<!-- GENERATED-BY: workspace-agents-md -->` on line 1.
- Any user-edited notes inside `<!-- CUSTOM:START --> ... <!-- CUSTOM:END -->` are preserved verbatim across regenerations.
- `--write` upgrades stock `-EnableAI` bootstrap files and previously generated files safely, but **refuses** to overwrite an unmanaged hand-authored `AGENTS.md` unless `--force` is passed.
- Works identically across any DeepExtractIDA workspace (extracted Windows binaries, drivers, services, or a fresh extraction root).
