# Workspace Identifier Lookup

## Overview

Discover and invoke the active workspace's offline identifier lookup CLI (`tools/*/scripts/*_lookup.py`) to decode subsystem-specific hex identifiers (IOCTLs, status/bugcheck codes, pool tags, GUIDs, or domain constants) without re-scanning SQLite databases.

Usage:
- `/lookup --list-tools` -- list discovered workspace lookup CLIs
- `/lookup <query>` -- forward a query or tool-specific flags (e.g., `/lookup --ioctl 0x223490`)
- `/lookup --json -- <tool_flags...>` -- return normalized JSON envelope

## Steps

### Step 0: Preflight Validation

Validate arguments using `helpers.command_validation.validate_command_args("lookup", {...})`.

### Step 1: Run Workspace Lookup Wrapper

Execute `.claude/skills/workspace-lookup/scripts/run_lookup.py` from the workspace root, forwarding any tool-specific flags after `--`:

```bash
python .claude/skills/workspace-lookup/scripts/run_lookup.py --json -- <args...>
```

If no lookup tool exists in the current workspace, report the `NOT_FOUND` message clearly and fall back to `/search` (`helpers/unified_search.py`).

## Output

Present the decoded identifier metadata, owning module/handler symbol and VA (when present), and documentation cross-references returned by the lookup tool.
