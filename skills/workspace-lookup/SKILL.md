---
name: workspace-lookup
description: Discover and invoke workspace-local offline identifier lookup CLIs (tools/*/scripts/*_lookup.py) with standardized JSON envelope output. Use via /lookup to decode workspace-specific IOCTLs, status codes, pool tags, GUIDs, MSRs, or subsystem constants without scanning SQLite analysis DBs.
cacheable: false
depends_on: []
---

# Workspace Lookup

## Purpose

Provides a workspace-agnostic wrapper around offline diagnostic lookup CLIs stored under `<workspace_root>/tools/*/scripts/*_lookup.py`. Because the `.claude/` runtime is shared across workspaces (Windows kernel drivers, user-mode services, networking suites, etc.), `run_lookup.py` discovers the active workspace's lookup CLI dynamically and forwards all domain-specific flags verbatim without hardcoding subsystem flags in `.claude/`.

## When to Use

- Decoding hex IOCTL codes, status/bugcheck codes, pool tags, GUIDs, or subsystem-specific constants when the workspace provides an offline lookup tool
- Listing available lookup tools in the current workspace (`--list-tools`)
- Running a workspace lookup tool's built-in `--self-test` or `--stats` check

## When NOT to Use

- Searching raw function names, strings, or APIs inside SQLite analysis DBs -- use `.claude/helpers/unified_search.py` or `/search`

## Utility Scripts

Scripts live in `.claude/skills/workspace-lookup/scripts/` (`_common.py` for bootstrap and `run_lookup.py` for discovery and execution).

```bash
# List discovered lookup CLIs in the current workspace
python .claude/skills/workspace-lookup/scripts/run_lookup.py --list-tools --json

# Forward any workspace-specific query (text or normalized --json envelope)
python .claude/skills/workspace-lookup/scripts/run_lookup.py --json -- --ioctl 0x223490
python .claude/skills/workspace-lookup/scripts/run_lookup.py -- --self-test

# Select an explicit tool when multiple lookup CLIs exist
python .claude/skills/workspace-lookup/scripts/run_lookup.py --tool tools/<suite>/scripts/<name>_lookup.py --json -- <query>
```

## Contract & Graceful Degradation

- Always invokes the discovered Python script with `shell=False` and forwards child `stderr` verbatim.
- With `--json`, wraps the child's JSON output in a standardized envelope with top-level `"status"` (`"ok"` or `"error"`), `"tool"`, `"exit_code"`, and `"result"`.
- On workspaces without a lookup CLI, exits cleanly with structured `NOT_FOUND` JSON error.
