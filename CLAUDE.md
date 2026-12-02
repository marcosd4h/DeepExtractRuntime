# DeepExtractIDA Agent Analysis Runtime

AI-driven binary analysis runtime that turns IDA Pro decompiled code, grouped
disassembly, and SQLite Schema v4 analysis databases into structured, queryable
intelligence. Analyzes Windows PE binaries (`.exe`, `.dll`, `.sys`) via slash
commands, specialized agents, analysis skills, shared helper modules, and host
tools across Claude Code, Cursor, OpenAI Codex, `omp` (`oh-my-pi`), and other
open [`AGENTS.md`](https://agents.md/) runtimes.

---

## Quick Rules

- All extraction databases are **read-only** (`?mode=ro` + `PRAGMA query_only = ON`). Never write to them.
- **Always use helpers** for DB access, function resolution, error handling, vtable/decompilation checks, and classification -- never reimplement what `helpers/` provides.
- Read a skill's `SKILL.md` before invoking it for the first time.
- Use `--json` when capturing script output programmatically; data to stdout, progress/errors to stderr.
- After resolving a function, use `--id <function_id>` in all subsequent calls.
- Prefer cached results from `cache/`. Never pass `--no-cache` unless the user explicitly asks.
- Degrade gracefully on missing data -- never crash with opaque errors; explain what is missing.
- **Never suppress stderr** when running skill scripts. Do not use `2>/dev/null` or equivalent redirections -- structured errors and diagnostics are emitted on stderr by design. Suppressing them hides the exact information needed to debug failures.
- When operating against a detached extraction directory (no `.claude/` overlay inside `<StorageDir>`), pass `--workspace-root <StorageDir>` to workspace-resolving scripts (`find_module_db.py`, `lookup_function.py`, `resolve_function_file.py`, `index_functions.py`, `unified_search.py`, etc.).
- Before creating or modifying a command, skill, or agent, read the corresponding authoring guide in `docs/` and follow its checklist.

---

## Workflow Principles

- **Plan before building.** Enter plan mode for any non-trivial task (3+ steps or architectural decisions). Write detailed specs upfront to reduce ambiguity. If something goes sideways, stop and re-plan immediately.
- **Use subagents liberally.** Offload research, exploration, and parallel analysis to subagents. One task per subagent for focused execution. For complex problems, throw more compute at it via subagents.
- **Verify before marking done.** Never mark a task complete without proving it works. Diff behavior between main and your changes. Run tests, check logs, demonstrate correctness. Ask yourself: "Would a staff engineer approve this?"
- **Demand elegance.** For non-trivial changes, pause and ask "is there a more elegant way?" If a fix feels hacky, implement the clean solution. Challenge your own work before presenting it.
- **Fix bugs autonomously.** When given a bug report, just fix it. Point at logs, errors, failing tests -- then resolve them. Zero context switching required from the user.
- **Simplicity first, minimal impact.** Make every change as simple as possible. Find root causes, not temporary fixes. Changes should only touch what is necessary.

---

## Supported Agent Runtimes & Open `AGENTS.md` Support

DeepExtractIDA (`-EnableAI`) writes `<StorageDir>/AGENTS.md` at the extraction
root, while the runtime maintains byte-identical `.claude/AGENTS.md` and
`.claude/CLAUDE.md` files for full cross-agent compatibility:

- **Claude Code**: Reads `.claude/CLAUDE.md`, `.claude/rules/*.md`, and `.claude/settings.json` (`SessionStart`, `Stop`, `SessionEnd` hooks).
- **Cursor**: Discovers `<StorageDir>/AGENTS.md` natively, loads rules from `.cursor/rules/*.mdc` (frontmatter twins of `.claude/rules/*.md`), and executes `.cursor/hooks.json` (`sessionStart`, `stop`, `sessionEnd`, `version: 1`).
- **OpenAI Codex & `AGENTS.md`-compatible agents**: Discover `<StorageDir>/AGENTS.md` and `.claude/AGENTS.md`, and read rules from `.claude/rules/*.md`.
- **`omp` (`oh-my-pi`)**:
  - **Interactive / print CLI**: `bin/deepextract-omp --project <StorageDir> -- [omp flags]` (`python -m helpers.deepextract_omp`) links `.omp/{rules,agents,commands,skills,extensions}` and writes `.omp/.deepextract_runtime.json` so standalone-detached and `.claude/` workspaces both discover commands, skills, rules, and Claude-compatible lifecycle hooks via `omp/extensions/claude-hooks-bridge.ts`.
  - **Headless JSON-RPC client & 13 host tools**: `helpers/omp_rpc_client.py` drives `omp --mode rpc` over JSON-RPC v2 and (`--host-tools`) registers 13 read-only DeepExtract host tools (`function-record`, `call-edges`, `function-locate`, `import-export`, `security-dossier`, `com-server`, `rpc-interface`, `winrt-class`, `unified-search`, `entrypoint-rank`, `function-classify`, `com-methods`, `winrt-methods`).

---

## Getting Started

1. **See available modules**: The `sessionStart` hook injects a module summary automatically. If not visible, run `find_module_db.py --list --json` or scan `extracted_dbs/` for `.db` files and `extracted_code/` for module directories.
2. **Triage a module**: `/triage <module>` -- identity, classification, call graph, attack surface, recommendations.
3. **Drill into a function**: `/explain <module> <function>` for quick understanding, `/audit <module> <function>` for security assessment.

Use lightweight commands (`/explain`, `/verify-decompiler`, `/search`) for quick answers;
heavyweight commands (`/audit`, `/lift-class`, `/full-report`) for deep analysis. Run `/health` to diagnose workspace issues.

For a guided walkthrough, read `docs/ONBOARDING.md`.

---

## Architecture & Extraction Format (v0.9.16 / Schema v4)

```
Commands  -->  Agents  -->  Skills  -->  Helpers  -->  Data (Schema v4 DBs + JSON + C++/ASM)
```

Full details: `docs/architecture.md` and `docs/data_format_reference.md`.

- **Schema v4 SQLite Databases** (`extracted_dbs/<module>_<hash>.db`, 16-hex SHA-256 path hash or legacy 10-hex MD5):
  - `segments` table: raw virtual segment metadata and zlib-compressed bytes (`seg_index`, `name`, `start_ea`, `end_ea`, `virtual_size`, `perm`, `seg_type`, `compression`, `data_blob`), queried via `db.get_segments()`, `db.get_segment_at_ea()`, and `db.read_segment_bytes()`.
  - `file_info` v4 columns: `pe_image_base`, `ida_image_base`, `pe_header_blob`, `data_directories`, `tls_directory` (unsigned 64-bit EAs normalized via `to_unsigned_ea()`).
  - `imports` table: `UNIQUE(module_name, mangled_name, iat_ea)` preserving distinct standard IAT and delay-load `.didat` slots.
  - `analyzed_files.db` tracking DB: module index with `run_id` and `failed_attempts`.
- **DeepExtractIDA v0.9.16 Artifacts & Metadata**:
  - `extracted_code/<module>/*.asm`: grouped disassembly files (when `-GenerateAsm` / `--generate-asm` is enabled), indexed under `asm_files` in `function_index.json` (`resolve_asm_file()`).
  - `is_flirt_lib` / `FLIRT_LIB`: FLIRT-matched library functions in `function_index.json`, normalized to `"FLIRT_LIB"` by `get_library_tag()` and `is_library_function()`.
  - `stack_frame` v2: `has_gs_cookie`, `canary_evidence`, `stack_vars`, `hexrays_lvars`, `saved_regs_size`, and `exception_handlers` (do not rely on legacy `has_canary`).
  - `rtti_vtable`: structured RTTI `address`, `class_name`, `base_classes`, `subobject_offset`, `slot_count`, and `source` metadata inside `vtable_contexts` (`parse_vtable_context_classes()`).
  - `hexrays_warning` & `switches`: benign `{"stage": "hexrays_warning", ...}` entries separated from hard `analysis_errors` via `partition_analysis_diagnostics()`, and jump-table metadata under `loop_analysis["switches"]`.

---

## Key Directories

| Directory    | Purpose                                           | Index                                  |
| ------------ | ------------------------------------------------- | -------------------------------------- |
| `commands/`  | Slash-triggered workflows (`.md` files)           | `commands/README.md`, `registry.json`  |
| `skills/`    | Reusable analysis pipelines with Python scripts   | `skills/README.md`, `registry.json`    |
| `agents/`    | Specialized subagents for multi-step orchestration| `agents/README.md`, `registry.json`    |
| `helpers/`   | Shared Python modules (30+) -- import, don't reimplement | `helpers/README.md`             |
| `hooks/`     | Cross-platform lifecycle hooks (`sessionStart`, `stop`, `sessionEnd`) | `hooks/README.md`, `hooks.json` |
| `rules/`     | Canonical workspace rules (`.md`) mirrored to `.cursor/rules/*.mdc` | `rules/workspace-layout.md` |
| `bin/`       | CLI launchers (`deepextract-omp`, `deepextract-omp.cmd`) | `docs/omp.md`                   |
| `omp/`       | `oh-my-pi` TypeScript extensions (`claude-hooks-bridge.ts`) | `docs/omp_complete_reference.md` |
| `bootstrap/` | Extraction-root `AGENTS.md` / `CLAUDE.md` templates | `bootstrap/AGENTS.md`                |
| `docs/`      | Architecture, authoring guides, format references | See progressive disclosure index below |
| `config/`    | Runtime defaults, pipelines, and `config/omp/` profiles | `config/defaults.json`           |
| `config/pipelines/` | Example YAML pipeline definitions for batch mode | `docs/pipeline_guide.md` |

---

## When You Need To...

Read the relevant doc **on demand** -- don't front-load this context.

| Task                                    | Read                                          |
| --------------------------------------- | --------------------------------------------- |
| Understand the data model / Schema v4   | `docs/data_format_reference.md`               |
| Write a new skill                       | `docs/skill_authoring_guide.md`               |
| Write a new command                     | `docs/command_authoring_guide.md`             |
| Write a new agent                       | `docs/agent_authoring_guide.md`               |
| Use the helper library                  | `helpers/README.md`, `docs/helper_api_reference.md` |
| Call extractor scripts (find / list / extract) | `rules/script-invocation-guide.md`           |
| Run `omp` CLI, RPC client, or 13 host tools | `docs/omp.md`, `docs/omp_rpc_integration.md`, `docs/omp_host_tools.md` |
| Understand caching                      | `docs/cache_conventions.md`                   |
| Run headless/batch analysis pipelines   | `docs/pipeline_guide.md`                      |
| Parse `file_info.json`                  | `docs/file_info_format_reference.md`          |
| Parse `function_index.json`             | `docs/function_index_format_reference.md`     |
| Extractor CLI / invocation acceptance   | `docs/plans/extractor-cli-and-invocation-port.md` |
| Parse `module_profile.json`             | `docs/module_profile_format_reference.md`     |
| Optimize for large modules              | `docs/performance_guide.md`                   |
| Debug workspace issues                  | `docs/troubleshooting.md`                     |
| Understand end-to-end data flow         | `docs/integration_guide.md`                   |
| See concrete usage examples             | `docs/examples.md`                            |
| Get started (guided walkthrough)        | `docs/ONBOARDING.md`                          |

---

## Conventions

These apply to **every** script, skill, and agent.

- **Error handling**: Entry scripts use `emit_error(msg, code)`. Library code raises `ScriptError(msg, code)`. Non-fatal issues use `log_warning()`. Wrap DB ops with `db_error_handler()`. Codes: `NOT_FOUND`, `INVALID_ARGS`, `DB_ERROR`, `PARSE_ERROR`, `NO_DATA`, `AMBIGUOUS`, `UNKNOWN`.
- **JSON output**: `--json` emits one JSON dict to stdout with a `"status"` key. Without it, human-readable output. Progress/errors always go to stderr.
- **Decompilation sentinels**: Always check `has_real_decompiled(code)` (`helpers.individual_analysis_db`) rather than bare truthiness -- Hex-Rays failure strings (`"Decompilation failed: ..."`, `"Decompilation skipped (blacklisted)"`, etc.) are non-empty strings.
- **Workspace pattern**: When a workflow runs 2+ skills, create a run directory in `workspace/` with `manifest.json`, per-step `results.json` and `summary.json`.
- **Grind loop**: For batch tasks with 3+ items, use the session-scoped scratchpad checklist in `hooks/scratchpads/{session_id}.md`. The stop hook re-invokes for unchecked items (up to 10 iterations) and stops cleanly on `DONE`, `COMPLETE`, `FINISHED`, or `BLOCKED`.
- **Rule twins & registry maintenance**: When adding or editing a rule in `rules/*.md`, synchronize its `.cursor/rules/*.mdc` twin (`tests/test_mdc_twins.py`). When adding a command, skill, or agent, update both `registry.json` and `README.md` in that directory.
- **Hooks**: `sessionStart` (`inject-module-context.py`) injects module context and session ID; `stop` (`grind-until-done.py`) checks the session scratchpad for remaining work; `sessionEnd` (`cleanup-workspace.py`) evicts stale workspace runs, agent state, and cache entries. All three hooks resolve detached workspaces safely via `resolve_hook_workspace_and_agent()`.

---

## Testing

Two testing tiers cover the runtime. See `docs/testing_guide.md` for full details.

**Unit tests** -- validate helpers, parsers, hooks, and internal modules in isolation:

```bash
python -m pytest tests/ -v
```

Also executed by `/health --full` (step 8).

**Integration tests** -- exercise full scripts against real analysis databases:

```bash
python helpers/qa_runner.py
```

The runner parses `docs/testing_guide.md`, resolves DB paths, executes each
script-level test case, and validates output against the JSON output convention.
