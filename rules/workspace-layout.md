---
description: Workspace directory layout and data location reference
alwaysApply: true
---

# Workspace Data Layout

| Path | Contents |
|------|----------|
| `AGENTS.md` (or `CLAUDE.md`) | Extraction-root bootstrap instructions (`<StorageDir>/AGENTS.md` written by `-EnableAI`, deferring to `.claude/AGENTS.md` / `.claude/CLAUDE.md`) |
| `extracted_code/{module}/` | Decompiled `.cpp` files, optional `.asm` disassembly files (`-GenerateAsm`), `file_info.json`/`file_info.md`, `function_index.json` (`asm_files`, `is_flirt_lib`), and `module_profile.json` |
| `extracted_code/{module}/reports/` | Saved reports, visualizations, and analysis artifacts (`.md`, `.html`, `.h`) |
| `extracted_dbs/` | Read-only SQLite Schema v4 analysis DBs (`<module>_<hash>.db` with 16-hex SHA-256 path hash or legacy 10-hex MD5 suffix) + `analyzed_files.db` tracking DB |
| `.claude/AGENTS.md` / `.claude/CLAUDE.md` | Authoritative runtime instructions (byte-identical UTF-8 without BOM) |
| `.claude/helpers/` | Shared Python library (30+ modules) -- **use for all script development** |
| `.claude/docs/` | Architecture, authoring guides, Schema v4 / `omp` format references, testing, and onboarding |
| `.claude/skills/` | Analysis skills with helper scripts in `scripts/` subdirs |
| `.claude/agents/` | Subagent definitions and scripts |
| `.claude/commands/` | Slash command definitions (`.md` files) |
| `.claude/hooks/` | Lifecycle hooks (`sessionStart` context injector, `stop` grind loop, `sessionEnd` cleanup) |
| `.claude/rules/` | Canonical workspace rules (`.md`) mirrored to `.cursor/rules/*.mdc` |
| `.claude/bin/` | CLI launchers (`deepextract-omp`, `deepextract-omp.cmd`) |
| `.claude/omp/` | `oh-my-pi` TypeScript extensions (`claude-hooks-bridge.ts`) |
| `.claude/cache/` | Cached skill-script results (validated by DB mtime + 24h TTL, use `--no-cache` to bypass) |
| `.claude/workspace/` | Run directories for multi-step workflow handoff |
| `.claude/config/` | `defaults.json`, `pipelines/`, and `omp/` provider/profile configs |
| `.claude/tests/` | Test files + `conftest.py` |
| `.cursor/` | Cursor IDE `hooks.json` and `rules/*.mdc` twins |
| `.omp/` | Optional managed discovery links and `.deepextract_runtime.json` manifest created by `deepextract-omp` |

## Schema v4 Database Tables (`extracted_dbs/<module>_<hash>.db`)

Per-module SQLite databases are opened strictly read-only (`?mode=ro` + `PRAGMA query_only = ON`) and contain:

- `schema_version`: schema version record (current version `4`).
- `file_info`: PE metadata, imports/exports JSON, security mitigations, and Schema v4 columns (`pe_image_base`, `ida_image_base`, `pe_header_blob`, `data_directories`, `tls_directory`).
- `functions`: per-function decompiled C++, assembly, signatures, xrefs, `vtable_contexts` (including `rtti_vtable`), `stack_frame` v2 (`has_gs_cookie`, `canary_evidence`), `loop_analysis` (`switches`), and `analysis_errors` (`hexrays_warning` partitioned from hard errors).
- `function_xrefs`: indexed inbound/outbound cross-reference rows.
- `imports`: normalized import rows with `UNIQUE(module_name, mangled_name, iat_ea)` preserving both standard IAT and delay-load `.didat` slots.
- `globals`: global variable addresses, sizes, sections, writability, and access types.
- `segments`: virtual segment headers and zlib-compressed raw bytes (`seg_index`, `name`, `start_ea`, `end_ea`, `virtual_size`, `perm`, `seg_type`, `compression`, `data_blob`).

Use `file_info.json` (not `.md`) for fast programmatic metadata lookups, `module_profile.json` for pre-computed module-level metrics, `function_index.json` for `.cpp`/`.asm` file mapping and `is_flirt_lib` (`FLIRT_LIB`) filtering, and Schema v4 analysis DBs for assembly, xrefs, strings, loops, and raw segment bytes.

## Script Development

When developing new skill scripts, agent scripts, or hooks, always import from `.claude/helpers/` for database access, function resolution, error handling, classification, JSON output, caching, and all other shared operations. Read `.claude/helpers/README.md` for the full categorized developer reference with import patterns and operation-to-helper mappings. Never reimplement what a helper already provides.
