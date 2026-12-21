---
name: workflow-artifacts
description: >-
  Search, traverse, and read workflow artifacts produced by AI scanners,
  findings ledgers, validation runs, and workspace runs. Normalizes findings,
  ledgers, validations, failure modes, and runtime observations into one
  compact record. Use when locating a finding across reports and work/findings,
  listing terminal or round verdicts, or opening the files that belong to one
  finding id.
cacheable: false
depends_on: []
---

# Workflow Artifacts

Query the durable outputs of scanner, audit, and analysis workflows. The index
is read-only. It does not parse analysis databases and it does not read
decompiled or assembly blobs.

## When to Use

- A function name, finding id, verdict, or bug class must be resolved to the
  files that mention it.
- A finding id must be followed from a scanner report to its `work/findings`
  ledger, failure-mode row, and runtime observation.
- The question is which stores exist in this workspace and how many records
  each one holds.

## When NOT to Use

- Searching decompiled code, strings, or exports. Use `/search`
  (`helpers/unified_search.py`).
- Reading one known JSON file. Use `helpers/json_extract.py` on the path
  this skill returns.
- Listing only workspace run manifests. Use `/runs`.

## Stores

| Store | Path | Record |
| --- | --- | --- |
| `scanner_report` | `reports/**/*.findings.json` | One record per true positive, false positive, false lead, and related list |
| `finding_ledger` | `work/findings/<id>/batch_rounds.json` | One ledger; round verdicts stay on the ledger |
| `failure_mode` | `work/failure_mode_database.jsonl` | One JSONL object; `constraint_class` is `status` |
| `runtime_observation` | `work/runtime_observations.jsonl` | One JSONL object |
| `workspace_run` | `.claude/workspace/<run>/` | `manifest.json`, a `read_ledger.jsonl` leftover, or `hook_runs` |

Loose files under `.claude/workspace/` are not records. A `findings` array that
repeats `true_positives` is emitted once.

## Field normalization

The compact record uses one name per concept:

- `function` follows `primary_function`, `function`, `function_name`, `affected_component.function` when that value is a non-empty string on a dict, the last identifier in `call_chain`, the last `affected_functions` entry, then `entry_point`. Prose call-chain entries are omitted. Every explicit name remains in `functions`. `affected_component.binary` fills `module` when the top-level module string is empty.
- `bug_class` follows `vulnerability_class`, `vulnerability_type`, `bug_class`, `primary_bug_class`.
- `verdict` follows `skeptic_verdict`, `terminal_verdict`, `verdict`, `last_verdict`. Ledger `rounds[].verdict` values are also matched.
- `finding_id` follows `finding_id`, `id`, `hypothesis_id`, `scanner_hypothesis_id`. Other id fields are `aliases`.

`verdict` matching is exact and case-insensitive. `function`, `finding_id`, `bug_class`, `module`, and `text` are case-insensitive substrings on `search`. `show` keeps a hit only when `finding_id` or an alias equals the query under casefold, and it applies the limit after that equality test. `text` searches the compact card, not the source file. Records that share a finding id inherit a missing function, bug class, or module from another store, so a ledger matches the function named on its scanner report.

## Commands

Run from the workspace root. Add `--json` for one JSON document.

```bash
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py catalog --json
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py search --function <name> --json
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py search --verdict TRIGGER_BLOCKED --store finding_ledger --json
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py search --bug-class oob_read --kind true_positive --json
python .claude/skills/workflow-artifacts/scripts/query_artifacts.py show --finding-id <id> --json
```

The same commands are `python .claude/helpers/workflow_artifacts.py`.

A search with no filter is `INVALID_ARGS`. A search with zero matches is `NO_DATA`. `catalog` on an empty workspace returns zero counts.

## Read a hit

1. Run `search` or `show`.
2. Take `path` from the hit.
3. Read that file with `json_extract.py` when the full object is required.
4. Use `show` sibling file names to see `validation.json` and the other files in that folder.

Do not treat a hit as proof of a vulnerability. It is an index of what a prior workflow wrote.
