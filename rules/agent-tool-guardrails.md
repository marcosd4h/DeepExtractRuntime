---
description: Decision-point checklist for Shell commands and data access -- prevents common anti-patterns
alwaysApply: true
---

# Agent Tool Guardrails

## Before Every Shell Command

Stop and verify all six:

1. **Check the shell type.** Read the `Shell:` field from the session's
   user_info (e.g. `Shell: bash`, `Shell: powershell`, `Shell: cmd`).
   Use syntax that matches the detected shell:
   - **bash**: `var=$(cmd)`, `mkdir -p`, `[ -d ... ] &&`, `date +%Y%m%d`
   - **powershell**: `$var = Get-Date`, `New-Item -ItemType Directory`, `Out-Null`
   - **cmd**: `set var=...`, `mkdir`, `if not exist ... ()`
   Never mix syntaxes. When in doubt, default to **bash** (POSIX-compatible).
2. **No `2>/dev/null`** -- stderr carries structured error JSON; suppressing it hides failures.
3. **No `| python -c`** -- `--json` output is already a complete document. Run the command standalone and read the output directly from the Shell result.
4. **No `2>&1 |`** -- merging stderr into stdout breaks JSON parsing with "Extra data" errors.
5. **Is Shell the right tool?** If the data already exists as a static file (JSON metadata, decompiled code, workspace results), use the Read tool instead.
6. **Quote all file paths.** In bash, unquoted backslash paths are silently
   mangled (`C:\Users\teto` becomes `C:Usersteto`). Always wrap paths in
   double quotes or use forward slashes. This is critical for agent-tools
   output paths on Windows.

## Resolve-Before-Invoke (HARD)

Before running any skill or helper script that needs a module or analysis DB:

1. Resolve the module/DB first with
   `python helpers/validate_command_args.py <command> --module <name> --json`
   or
   `python skills/decompiled-code-extractor/scripts/find_module_db.py --list --json`
   (installed overlay: prefix `.claude/`). When the extraction is **not**
   this runtime overlay, pass `--workspace-root <extraction>` or
   `find_module_db.py --db <extraction>/extracted_dbs/analyzed_files.db`.
2. Take the script path from this table or `script-invocation-guide` — never invent paths.
3. Take flags and JSON keys from `script-invocation-guide` — never invent them.
4. Then invoke. Do not guess `<db_path>`.

`--module` is only a name alias. It does **not** select a detached extraction.

## Data Access Decision Tree

Before fetching any data, determine which tool to use:

| What you need | How to get it |
|---|---|
| One function's decompiled C/C++ **and** assembly (plus xrefs, strings, stack) | **`extract_function_data.py <db_path> --function <name> --json`** or `--id <N>`. Fallback to the `.cpp` file only if the analysis DB is absent. |
| Function name → module / `.cpp` path (index, not the body) | `lookup_function.py <name> --json` or `resolve_function_file.py <name>`. Add `--workspace-root` when the extraction is not the overlay. After lookup, extract with `--id`. |
| Static file on disk (file_info.json, module_profile.json, .cpp files) | **Read tool** on the file path |
| Computed analysis (classification, taint, call graph, etc.) | **Shell** -- run the skill script with `--json`, read output from Shell result |
| Workspace step results from a prior pipeline run | **Read tool** on `<run_dir>/<step>/results.json` |
| Module identity (file size, hashes, PDB, security posture) | Already in coordinator output `module_identity` dict (triage/security/full goals) |
| Specific field from a large JSON file (agent-tools output, workspace results) | `python .claude/helpers/json_extract.py <file> <key>` (auto-unwraps workspace envelopes), or Read tool with line range, or Grep tool. `json_extract.py` cannot walk `function_index.json` as a function-body wrapper. |
| IPC index diagnostics (overlay / CWD only) | `python .claude/helpers/ipc_index_inspect.py --summary` (or `--com`/`--rpc`/`--winrt` / `--edges`). `--edges` uses `Path.cwd()`. Do not use this for a detached extraction. |

## Positive Alternatives

| Instead of... | Do this... |
|---|---|
| `script.py --json 2>/dev/null` | `script.py --json` (let stderr flow) |
| `script.py --json \| python -c "..."` | `script.py --json` then read Shell output directly |
| Extract specific data from large JSON output | `python .claude/helpers/json_extract.py <file> <key>` or `Grep` tool on the file (json_extract auto-unwraps workspace envelopes; use `--raw` to query the envelope itself) |
| `script.py --json 2>&1 \| ...` | `script.py --json` (streams stay separate automatically) |
| Shell to read a JSON file | Read tool on the file path |
| `extract_function_data.py` for module metadata | Read `file_info.json` or `module_profile.json`, or use coordinator `module_identity` |
| `extract_function_data.py ... 2>/dev/null \| python -c "...d.get('assembly'...)"` | Run `extract_function_data.py <db_path> --function <name> --json` standalone; read **`assembly_code`** and **`decompiled_code`** directly from Shell output (wrong name `assembly` returns `None` silently -- see field schema in script-invocation-guide) |
| Unquoted backslash path: `json_extract.py C:\path\file` | Quoted: `json_extract.py "C:\path\file"` or forward slashes: `json_extract.py C:/path/file` |

## Portable extras

- Persist large `--json` output to a file and Read it; do not pipe through `python -c`.
- PowerShell 5.1 `>` writes UTF-16LE. Prefer `python script.py --json` and read the Shell result, or redirect with UTF-8 encoding.
- On Windows, `PYTHONPATH` entries are separated by `;`, not `:`.
