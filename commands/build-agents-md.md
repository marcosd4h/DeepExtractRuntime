# Build Workspace AGENTS.md

## Overview

Generate, preview, or verify the workspace-root `AGENTS.md` context guide from actual workspace contents (`extracted_code/`, `extracted_dbs/`, `docs/`, `reports/`, `work/findings/`, `tools/`, `idb_cache/`). This gives every new session and spawned subagent an accurate map of workspace-specific documentation, prior scanner reports, findings, and local tools.

Usage:
- `/build-agents-md` -- preview the generated `AGENTS.md` (`--dry-run`) or write it (`--write`)
- `/build-agents-md --write` -- write or refresh `<workspace_root>/AGENTS.md`
- `/build-agents-md --check` -- verify whether `<workspace_root>/AGENTS.md` is up to date
- `/build-agents-md --write --force` -- overwrite an existing hand-authored `AGENTS.md`

## Steps

### Step 0: Preflight Validation

Validate arguments using `helpers.command_validation.validate_command_args("build-agents-md", {...})`. If validation fails, report the errors and stop.

### Step 1: Run the Builder Script

Execute `.claude/skills/workspace-agents-md/scripts/build_agents_md.py` from the workspace root:

```bash
python .claude/skills/workspace-agents-md/scripts/build_agents_md.py --write --json
```

Use `--dry-run` to preview without writing, `--check --json` to verify freshness, or `--workspace <path>` for a non-default workspace root.

### Step 2: Verify Session Context Discovery

Optionally verify that `.claude/hooks/inject-module-context.py` detects the updated `AGENTS.md` as `workspace_guide` and preserves any notes inside `<!-- CUSTOM:START --> ... <!-- CUSTOM:END -->`.

## Output

Report the output path (`AGENTS.md`), previous file state (`absent`, `stock_bootstrap`, `managed`, or `hand_authored`), whether a `CUSTOM` block was preserved, and the discovered counts of modules, docs, reports, findings, and workspace tools.
