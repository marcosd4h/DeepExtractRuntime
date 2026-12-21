# Workflow Artifacts

## Overview

Search, traverse, and read the durable artifacts written by AI scanners,
audit workflows, and workspace runs. The command delegates to
the `workflow-artifacts` skill (`query_artifacts.py`, implemented in
`helpers/workflow_artifacts.py`).

Usage:

- `/workflow-artifacts catalog`
- `/workflow-artifacts search --function <name>`
- `/workflow-artifacts search --verdict <VERDICT> --store finding_ledger`
- `/workflow-artifacts search --bug-class <class> --kind true_positive`
- `/workflow-artifacts show --finding-id <id>`

This is an execute-immediately command. Run the query and return the result.
Do not ask for confirmation.

## Steps

### Step 0: Preflight

Validate arguments using `helpers.command_validation.validate_command_args("workflow-artifacts", {...})`.
No module database is required. The helper resolves the workspace root from
its own path. Pass `--root` only when the workspace is not the repo that
contains `.claude/helpers/workflow_artifacts.py`.

### Step 1: Choose the operation

- `catalog` when the question is which stores exist and how many records they hold.
- `search` when the question is a function, finding id, verdict, bug class, module, or compact-card substring.
- `show` when one finding id must be followed across scanner reports, `work/findings`, and workspace runs.

A search with no filter is invalid. Verdict matching is exact. `show` matches the finding id or an alias by case-insensitive equality, then applies the limit. The other search text filters are case-insensitive substrings of the compact record, not of decompiled code.

### Step 2: Run the helper

```bash
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py catalog --json
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py search --function <name> --limit 40 --json
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py search --verdict TRUE_POSITIVE --store scan_report --json
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py show --finding-id <id> --json
```

`NO_DATA` means the filters matched nothing. `INVALID_ARGS` means the search had no filter.

### Step 3: Open source files only for the hits that answer the question

Each hit carries `path`. Read that file with `python .claude/helpers/json_extract.py <path> --keys` or a specific key. `show` also lists sibling file names for finding folders. Do not walk `.claude/workspace/` loose files; they are outside the index.

## Output

Return the matching compact records: store, record kind, finding id, function, bug class, verdict, and path. For `show`, group the hits by store and name the sibling files. State `match_count` and whether the result was truncated. A hit is an index entry, not a vulnerability verdict.
