# Plan: Port extractor CLI + agent invocation teachers

**Status:** PLAN ONLY — do not implement until skeptic score >= 9.5.  
**Target:** 9.5/10 (implementation-protocol 7-criterion rubric).  
**Revision:** R4. **Skeptic score: 9.5/10** (independent subagent; `must_fix_before_9_5` empty). PLAN ONLY until the user asks to implement.  
**Source of truth (private):** `C:\code\Research\extractions\windows_server\hyperv_windows_server_insider\.claude`  
**Public dest:** this repo (`skills/`, `helpers/`, `agents/`, `rules/`).

---

## 1. Root-cause statement

The public runtime already *has* `extract_function_data.py`, `list_functions.py`, `find_module_db.py`, and two teacher rules — but they are an **older, thinner cut** of the private extractor surface. The v3 SQLite readers (`FunctionRecord.function_address`, `get_imports()`, prefix-aware assembly) were ported in a previous change; the **canonical extract CLI never emits those fields**, and the **rules that teach agents when/how to call the CLI** were not ported. Agents therefore Read `.cpp` files, invent JSON keys (`assembly`, `decompiled`, `xrefs`), and skip `find_module_db.py`.

This is not “the helper layer is missing.” It is: **the published extract schema and the always-applied invocation contract are incomplete.**

A second structural defect: name-resolve CLIs and the function-index discovery helpers bind `WORKSPACE_ROOT` / `EXTRACTED_CODE_DIR` at import (`skills._shared.bootstrap(__file__)` and `helpers.function_index._auto_workspace_root()`). That is this checkout, not a detached extraction. `--module` alone can never see `C:\tools\extractions\wesp_insider`. Threading `--workspace-root` only into the CLI argv, without `list_extracted_modules` / `resolve_module_dir` / `function_index_path`, still lists **this repo**.

---

## 2. Generalization gates

| Gate | Result |
|---|---|
| Substitution | **Pass.** Any PE module / function still needs: resolve DB → extract `--function`/`--id` → read `decompiled_code` / `assembly_code` / `function_address`. No WESP/Hyper-V constants in the mechanism. |
| Workspace portability | **Fail until (a)** `--workspace-root` (and/or `--db`) exists on name-resolve CLIs **and (b)** `list_extracted_modules` / `resolve_module_dir` / `function_index_path` honor `workspace_root/extracted_code` **and (c)** every helper CLI in §4.2 has a named detached decision. Extract-by-absolute-DB already works. `--module` as an argv alias does **not** fix this. After P2–P4 **plus** §6 discovery helpers, this gate passes. |

A fix that only hard-codes WESP or Hyper-V names **fails both gates** and is rejected.

---

## 3. Do-not-port (HARD)

| Item | Why |
|---|---|
| `helpers/read_function_for_scanner.py` | Scanner-engine ledger / hash-chain / wave budget |
| `extract_function_data.py` `--run-dir`, `--entry-id`, `_log_read_if_scan_active` | Same ledger |
| Private `--workspace-dir` / `--workspace-step` on `validate_command_args` | Those are **scanner run-dir** persist flags, not an extraction root. Public uses a **new** `--workspace-root` instead. |
| `command_validation` scanner/PoC/MSRC/`vmbus-inject`/`create-poc` entries | Lab / exploit |
| Invocation-guide lab sections (DoS, PDF, Hyper-V KD, `vmbus_inject`, impact context, variant miner, IDA remote) | Lab |
| Guardrails “Related Capabilities”, TTD/WinRM, `stop-file-script.ps1` | Lab |
| `discover_dispatch_tables.py` / dispatch-audit / COM-RPC-WinRT *audit* signatures | Scripts do not exist on public |
| Private `get_imports()` 2-key shape | Do not regress public 13-key rows |
| Private `start_address` → `function_id` when address is NULL | Wrong on v3-migrated DBs |
| `--pretty` on extract | Private no-op; do not pretend it pretty-prints |
| Private `lookup --from-file` `print(json.dumps(...))` | Violates public JSON convention (no `"status"`). Use `emit_json`. |

`json_extract.py` stays a JSON-file helper, not a SQLite reader.

---

## 4. What public already has (do not re-implement)

| Surface | State |
|---|---|
| `individual_analysis_db` / `FunctionRecord` v3 + `start_address` | Done; public ahead of private. No extract-schema change. |
| `analyzed_files_db` | Already shipped. No extract-schema change. |
| `db_paths` (`resolve_db_path`, `workspace_root_from_*`) | Done. Used by extract-by-abs-DB. |
| `sql_utils` | Already shipped. No extract-schema change. |
| `findings_store` | Workspace findings SQLite, not an extraction DB. No change. |
| `function_resolver` | Has `resolve_function` only. **No** `lookup_db_function_id`. |
| `get_imports()` / `get_globals()` | Done (13-key imports). |
| Extract / list / find / discover_workspace_ipc | Exist; extract 261 vs private 431. |
| `find_module_db.py --db` | Accepts a tracking-DB path; still joins relative `analysis_db_path` via bootstrap `WORKSPACE_ROOT`. `--json` is `emit_json_list("modules", [{file_name, file_extension, status, analysis_db_path}])`. **No** top-level `db_path`. |
| `lookup_function.py` | Missing `--from-file`; IDs from index only. |
| `batch_extract.py` | Byte-identical 579; builds via `func_to_lift_record`. |
| `batch_extract_function_data` | No v3 address keys. |
| `command_validation.validate_command_args()` | Library already accepts `workspace_root=`. Unknown command is **warning + ok=True**. **No public CLI.** |
| `helpers/__init__.py` | No `EXTRACT_ROW_KEYS` / `function_record_to_extract_dict` / `apply_db_function_ids` / `lookup_db_function_id`. |
| Teacher rules | Thinner; **`.cursor/rules` absent**. |
| `health_check.py` | Already has `--workspace PATH`. Do **not** add `--workspace-root`. |
| `ipc_index_inspect.py` | Overlay/CWD diagnostic. `--edges` uses `resolve_tracking_db(Path.cwd())`. |
| `unified_search.py` | Absolute `db_path` works. `--all` and relative `db_path` join `_auto_workspace_root()`. |

### 4.1 Schema callers (must name every writer)

| Function | File | Decision |
|---|---|---|
| `_build_function_dict` | `extract_function_data.py` | **In scope.** Shared builder + CLI extras `db_path`, optional `slice_applied`. **Strip** `stack_frame.has_canary`. |
| `_record_to_lifting_dict` | `helpers/batch_operations.py` | **In scope.** Shared builder + `dangerous_api_calls`. **Strip** `has_canary` (current helper contract). |
| `func_to_lift_record` | `agents/code-lifter/scripts/_common.py` | **In scope.** Compose shared builder (`strip_has_canary=False` or restore), then add `has_decompiled`, `has_assembly`, `module_name`, `role`, and **`dangerous_api_calls` (`or []`)** — lifting today and private both emit it; composing `EXTRACT_ROW_KEYS` without this extra **drops** it from `batch_extract.py`. **Do not drop `role`.** |
| `prepare_batch_lift` collect loop | `skills/batch-lift/scripts/prepare_batch_lift.py` | **In scope.** Compose `function_record_to_extract_dict` then add `module_name`. Keep **unstripped** `stack_frame.has_canary` (today it passes `parse_json_safe(func.stack_frame)` through). |
| `load_function_record` | `helpers/batch_operations.py` | **In scope (additive).** Keep slimmer contract; **add** the four v3 address keys. No `EXTRACT_ROW_KEYS` equality. |
| `load_function_record` | `skills/_shared/finding_base.py` | **Out of scope.** Different finding-envelope helper. |
| `load_all_functions_slim` | `helpers/batch_operations.py` | **Out of scope.** Slim scan rows. |
| `re_query.py` / `explain_function.py` | `agents/re-analyst/scripts/` | **Out of scope.** Nested/explain envelopes; `explain_function.py` uses the wrong key `decompiled` and is not the extract CLI. |

`batch_extract.py` itself stays byte-identical except it inherits v3 keys via `func_to_lift_record`.

### 4.2 Helper CLIs (named detached decision)

| Script | Decision |
|---|---|
| `unified_search.py` | Absolute `db_path` already works (keep in §9). Add `--workspace-root` that **replaces** `_WORKSPACE_ROOT` for `--all` and relative `db_path` only. Do not teach `--all` without that flag for a detached extraction. |
| `ipc_index_inspect.py` | Overlay/CWD diagnostic. **Do not** add `--workspace-root`. **Do not** teach it for detached extractions. Invocation-guide: one sentence that `--edges` uses `Path.cwd()`. |
| `health_check.py` | Already has `--workspace PATH`. **Do not** add `--workspace-root`. Teach `--workspace` when diagnosing a detached tree. |
| `read_function_for_scanner.py` | Do-not-port (§3). |
| `validate_command_args.py` | Public CLI **missing**. Library already accepts `workspace_root=`. New CLI gets `--workspace-root`. |
| `discover_workspace_ipc.py` | **No `--workspace-root`.** `discover_workspace_ipc_servers()` has no workspace arg and is overlay-relative. Detached IPC discovery is **out of scope**. Do not teach this script for a detached extraction. |

---

## 5. Shared schema (single writer — no drift)

Private docs claim extract `--json` emits `function_address` / `function_end_address` / `function_size` / `function_flags`. **Neither CLI does.**

`helpers/extract_payload.py`:

```python
EXTRACT_ROW_KEYS = (
    "function_id", "function_name", "function_signature",
    "function_signature_extended", "mangled_name",
    "decompiled_code", "assembly_code",
    "string_literals", "outbound_xrefs", "inbound_xrefs",
    "vtable_contexts", "global_var_accesses", "stack_frame",
    "loop_analysis",
    "function_address", "function_end_address",
    "function_size", "function_flags",
)

def function_record_to_extract_dict(
    func: FunctionRecord,
    *,
    slice_range: tuple[int, int] | None = None,
    strip_has_canary: bool = True,
) -> dict: ...
```

Rules:

- Address fields: `int` on v3-fresh; `null` when the column is absent (v1) or NULL (v3-migrated). **Never** substitute `function_id`.
- Xrefs stay `simple_*` parsed JSON.
- Default `strip_has_canary=True` for extract CLI and `_record_to_lifting_dict`. Callers that must keep canary (`func_to_lift_record`, `prepare_batch_lift`) pass `strip_has_canary=False` **or** restore `has_canary` after compose.
- **`EXTRACT_ROW_KEYS` is the helper dict only.** CLI `--json` is that set **plus** `status` (from `emit_json`), `db_path`, and optional `slice_applied`. Batch helper may add `dangerous_api_calls`. Tests use **subset / additive** assertions, not `keys == EXTRACT_ROW_KEYS` on CLI output.
- **Do not document** `function_address_column_present` or `start_address` as extract JSON keys. Those are `FunctionRecord` internals (reference.md FunctionRecord table only).
- `--slice START:END` (1-indexed, inclusive) slices both code fields and sets `slice_applied` to `{start, end, total_dec_lines, total_asm_lines}` (private extract shape). Reject missing `:`, non-ints, `START > END`, and **`START < 1` → `INVALID_ARGS`** (do not silently clamp like private `max(0, start-1)`). Allow `START == END` (one line). `END` past last line → clamp to last line. Empty assembly → empty sliced assembly, still emit those four keys.
- **Human path:** header prints Address / End / Size / Flags when not `None`. `--slice` **also** slices the printed DECOMPILED / ASSEMBLY sections. **Do not** change section titles.
- `--pretty` unported.

---

## 6. Detached workspace flag (applies to every name-resolve path)

Skill `_common.py` does `WORKSPACE_ROOT = bootstrap(__file__)` → this repo. That remains the default.

Add **`--workspace-root PATH`** (extraction folder containing `extracted_code/` + `extracted_dbs/`). This is **not** private `--workspace-dir`.

Resolution when locating modules / indexes:

1. If `--workspace-root` is set → use it.
2. Else if `--db` (tracking) is set → `workspace_root_from_tracking_db(--db)` **and** use that root when turning relative `analysis_db_path` into an absolute module DB (today `find_module_db.py` does `WORKSPACE_ROOT / r.analysis_db_path`).
3. Else skill-bootstrap / `_auto_workspace_root()`.

`--module` is only an argv alias for the positional module name. **`--module` alone is not detached-ready.**

**Discovery helpers (required, not optional):**

```
list_extracted_modules(workspace_root: Path | None = None)
resolve_module_dir(name, workspace_root: Path | None = None)
function_index_path(name, workspace_root: Path | None = None)
load_function_index(module_name, *, workspace_root=None, warn_on_missing=True)
```

When `workspace_root` is set they scan `workspace_root/extracted_code`, **not** import-time `EXTRACTED_CODE_DIR`.

`lookup_function()` / `resolve_function_batch()` / `apply_db_function_ids()` take `workspace_root` and pass it into **those four**, not only `load_function_index`. Do **not** rely on lookup entries carrying `db_path` (they do not).

`load_all_function_indexes(*, workspace_root=None, max_modules=None)` must honor the same root. When `workspace_root` is set, **do not** read overlay `_global_function_index.json` / `_CONSOLIDATED_CACHE_FILE`.

`resolve_function_file(function_name, module_name=None, *, workspace_root=None)` forwards `workspace_root` into `lookup_function()`. The CLI `skills/function-index/scripts/resolve_function_file.py` is a **name-resolve CLI**: add `--workspace-root` and pass it into `list_extracted_modules` / `resolve_module_dir` / `load_function_index` (its `resolve_single` today calls those three with no root).

`lookup_function.py --workspace-root PATH` **without** `--module` must list modules from `PATH/extracted_code` and return **zero** modules from this checkout. Same for `resolve_function_file.py --workspace-root PATH` without `--module`.

**Cache:** `_load_function_index_file` already keys by resolved file path (safe). `list_extracted_modules` global cache **must** be keyed by the `extracted_code` directory (or skip the process-wide cache when `workspace_root` is not the import-time dir) so two roots cannot share one list. Consolidated `_global_function_index.json` stays overlay-only; do not read it when `workspace_root` is set.

---

## 7. Phased work

### P1 — Extract payload + CLI

- NEW `helpers/extract_payload.py`
- `extract_function_data.py` uses it; human header + sliced human dump
- `batch_operations._record_to_lifting_dict` and `load_function_record` (additive v3 keys)
- `func_to_lift_record` composes shared builder (`strip_has_canary=False` or restore) + lifting extras including `dangerous_api_calls` (`or []`)
- `prepare_batch_lift` collect loop uses the same builder + `module_name`; keeps canary
- Lazy-export `function_record_to_extract_dict`, `EXTRACT_ROW_KEYS`

CLI:

```
extract_function_data.py <db_path> --function <name> | --id <N> | --search "<pattern>" [--json] [--slice START:END]
```

Positional name stays. Docs prefer `--function`. Absolute `db_path` needs no `--workspace-root`.

### P2 — Supporting extractor CLIs

| Script | Change |
|---|---|
| `find_module_db.py` | `--module` alias; `--workspace-root`; keep `--db`. Abs module DB paths use the resolved workspace. `--json` stays `emit_json_list("modules", …)` with `analysis_db_path`. |
| `list_functions.py` | Keep index-fast path. Add optional `library` / `files` **only when present**. Required keys stay `{function_id, function_name, has_assembly, has_decompiled}`. |
| `lookup_function.py` | `--from-file`, `--skip-library`, `--workspace-root`. **`--from-file` requires `--json`** (private). Write the batch object with **`emit_json`**, not `print(json.dumps)`. CLI `--skip-library` **defaults off** so curated names are kept; do **not** inherit `resolve_function_batch(skip_library=True)`. Pass `workspace_root` into index load + `apply_db_function_ids` + `list_extracted_modules`. |
| `resolve_function_file.py` | **Name-resolve CLI.** Add `--workspace-root`; pass into `list_extracted_modules` / `resolve_module_dir` / `load_function_index`. Library `resolve_function_file(..., *, workspace_root=None)` forwards into `lookup_function()`. |
| `discover_workspace_ipc.py` | **No `--workspace-root`.** Overlay-relative; detached IPC discovery out of scope. Do not teach it for a detached extraction. |
| `unified_search.py` | `--workspace-root` replaces `_WORKSPACE_ROOT` for `--all` and relative `db_path`. |

### P3 — DB-authoritative IDs

Public does **not** have `lookup_db_function_id` today.

```python
def lookup_db_function_id(db, name) -> int | None:
    # 1. db.get_function_by_name(name)  # case_insensitive default True
    # 2. else db.get_function_by_mangled_name(name)
    # 3. if len == 1: return that id
    # 4. if len > 1: casefold-exact filter on function_name OR mangled_name
    # 5. return None when 0 or still > 1
```

Match private `helpers/function_resolver.py` exactly (including empty-name → `None`).

Then:

1. `apply_db_function_ids(entries, *, workspace_root=None)` — `resolve_module_db(mod, workspace_root)` when set; else `_auto`.
2. `resolve_function_batch(..., workspace_root=None)`.

Export from `helpers/__init__.py` and `function_index/__init__.py`.

**`resolve_function()` stays index-id-first.** Extract `--function` keeps calling `resolve_function()` on the **open analysis DB** (current public contract, ~20 callers). Do **not** rewrite that order in this port. `lookup_db_function_id` / `apply_db_function_ids` apply only to `lookup_function.py` index entries so the returned `function_id` is DB-authoritative for a later `extract_function_data.py --id`. Teachers: after lookup, extract with `--id`.

### P4 — `helpers/validate_command_args.py` CLI

```
validate_command_args.py <command> --module <name> [--workspace-root PATH]
  [--function NAME | --functions A,B | --functions-file PATH] [--depth N] [--json]
```

Pass `workspace_root=` into the existing library function.

**Unknown command:**

- **Library** stays **ok=True + warning** (`test_unknown_command_warns`).
- **CLI mirrors the library** (ok + warning, public command list in the warning). Agents are not taught a different contract.

Refuse `--workspace-dir` / `--workspace-step` / `--target` / `--regression`.

Port `parse_function_name_list`, `load_function_names_from_file`, `validate_functions_list` + mutual exclusion of the three function flags.

### P5 — Agent teachers

#### 5a. `rules/agent-tool-guardrails.md` (`alwaysApply: true`, **no globs**)

Port only:

1. Resolve-Before-Invoke (HARD) — module/DB via `validate_command_args.py` or `find_module_db.py --list --json` (**plus `--workspace-root` / `--db` when the extraction is not the runtime overlay**); script path from the table; flags/keys from the invocation guide; resolve then invoke.
2. **First** decision-tree row: DB-first `extract_function_data.py --function/--id --json`. Fallback to `.cpp` only if the DB is absent.
3. `lookup_function.py` / `resolve_function_file.py` rows (both take `--workspace-root` when the extraction is not the overlay).
4. `json_extract.py` cannot walk `function_index.json` as a wrapper.
5. Output persistence — list only public scripts.
6. Portable extras: large-output persist; UTF-16LE `>` on PS 5.1; `PYTHONPATH` is `;` on Windows.

Keep public items 1–6 (`2>/dev/null`, no `| python -c`, quote paths).

#### 5b. `rules/script-invocation-guide.md`

Keep mistake table + wrong-name table. Add Resolve-Before-Invoke, `--module` **and** `--workspace-root`/`--db`, v3 fields + EA-prefix, `--slice`/`slice_applied`, lookup `--json` schema, `--from-file` schema (`emit_json`), PYTHONPATH / truncation mistake rows.

**Delete the false Option B example.** Today the guide claims `find_module_db.py <module> --json` returns `{ "status": "ok", "db_path": "extracted_dbs/..." }`. That object does not exist. The script always `emit_json_list("modules", [{file_name, file_extension, status, analysis_db_path}])`. Document that schema for both `--list` and a filtered name query. Agents take `modules[0].analysis_db_path` and prefix `extracted_dbs/` (or use the absolute path when `--workspace-root`/`--db` resolved one).

Do not document scripts public does not ship. Do not teach `discover_workspace_ipc.py` or `ipc_index_inspect.py` as detached extractors.

#### 5c. Supporting rules

| Rule | Add |
|---|---|
| `json-output-convention.md` | Existing **JSON Output Rule 6** stays: errors go to stderr via `emit_error`. Add **JSON Output Rule 7** (Large output / redirect) and UTF-16LE `>` (no WinRM). Extract example uses `--function`. |
| `call-discovery-convention.md` | Forbid module-wide LIKE/regex on `decompiled_code` / `assembly_code`. |
| `cache-conventions.md` | Still do not cache extract. Cache path: `.claude/cache/` **or** repo-root `cache/`. `alwaysApply: true`, **no globs**. Do **not** invent an `algorithm_version` field — `helpers/cache.py` and `docs/cache_conventions.md` have no such key. |
| `missing-dependency-handling.md` | One sentence: JSON-only is secondary when the DB exists. |
| `ai-scanner-orchestration.md` | Skeptic/scanner command template must be `extract_function_data.py <db_path> --function <name> \| --id <N> --json`. |

#### 5d. Cursor `.mdc` twins

1. `rules/*.md` remains source of truth.
2. Commit `.cursor/rules/<stem>.mdc` for **every** public `rules/*.md`.
3. **Frontmatter:** copy `alwaysApply`, `description`, and existing `globs` from the `.md`. Body after the closing `---` is byte-identical.
4. **If the `.md` has `alwaysApply: true` and no `globs` key** (`agent-tool-guardrails.md`, `cache-conventions.md`), the `.mdc` twin **must also omit `globs`**. Union dual-layout globs **only** when the `.md` already has `globs`.
5. Consistency test asserts **`alwaysApply` equality** (and `description`), not only body-after-`---`. A body-only match that drops `alwaysApply` is a **fail**. A twin that **adds** `globs` to an alwaysApply-only file is a **fail**.
6. Dual globs (only when the `.md` already has globs):

```yaml
globs:
  - ".claude/skills/*/scripts/*.py"
  - "skills/*/scripts/*.py"
  - ".claude/agents/*/scripts/*.py"
  - "agents/*/scripts/*.py"
  - ".claude/commands/*.md"
  - "commands/*.md"
  - ".claude/helpers/**/*.py"
  - "helpers/**/*.py"
```

7. Bootstrap still copies `.claude/rules/*.md` → `.cursor/rules/*.mdc` after clone-as-`.claude/`. Committed `.mdc` files make the **source checkout** attach teachers without bootstrap. Source checkout uses committed twins; clone-as-`.claude/` uses bootstrap. They must not fight (same body, same `alwaysApply`).

### P6 — Skill / command / reference

| File | Change |
|---|---|
| `SKILL.md` | `--function`; field + wrong-name tables; v3 + EA-prefix; `--slice`; `--workspace-root` on find/lookup; `--json` on machine examples. Typical sequence find → list → extract. Class batch via `batch_extract.py`. |
| `reference.md` | FunctionRecord table: add v3 columns + `function_address_column_present` + `start_address` **here only**. Extract CLI JSON table = `EXTRACT_ROW_KEYS` + `db_path` + optional `slice_applied`. Fix stale helper snippets. |
| `README.md` (skill) | `discover_workspace_ipc.py` (overlay-only); `--function` / `--slice` / `--workspace-root`. |
| function-index SKILL | `--from-file` requires `--json`; `--workspace-root`; DB-authoritative IDs. |
| `commands/explain.md` | Extract is **primary** for decompiled+assembly. `--function` / `--id`. |
| `commands/search.md` | After a name hit → `extract_function_data.py --id`. |
| `code-lifter.md`, `re-analyst.md` | Teach `--function`. |
| `CLAUDE.md` | One “When You Need To…” row pointing at the invocation guide. |
| `docs/helper_api_reference.md`, `helpers/README.md` | Shared builder, ID helpers, `--workspace-root` CLIs. |

Do not list FunctionRecord-only fields as extract `--json` keys.

---

## 8. Tests (fail-then-pass)

| Test | Asserts |
|---|---|
| `tests/test_extract_payload.py` | Helper dict keys == `EXTRACT_ROW_KEYS`. v1 → addresses `None`. v3-fresh → ints. v3-migrated NULL → `None` not `function_id`. Slice bounds, `START==END`, `START<1` → error, clamp past end, empty asm. |
| CLI tests | `--json` keys **⊇** `EXTRACT_ROW_KEYS` plus `status`, `db_path`; `slice_applied` only when `--slice`. **Human** path: header contains `0x` address on v3 fixture; `--slice` without `--json` still truncates printed bodies. |
| `func_to_lift_record` | Still has `role`, `has_decompiled`, `module_name`, `dangerous_api_calls`, and `stack_frame.has_canary` when the record had it; also the four v3 keys. |
| `prepare_batch_lift` rows | Four v3 keys present; `module_name` present; canary kept if present. |
| `list_functions` | Required 4 keys always present; `library`/`files` absent is valid. |
| `lookup_db_function_id` | unique / missing / overload → `None` when >1; casefold-exact among CI hits. |
| `resolve_function_batch` | Schema + `workspace_root=` finds a tmp extraction, not this repo. |
| `lookup_function` / `resolve_function_file` (`--workspace-root tmp`) **without** `--module` | Returns **zero** modules from this checkout. |
| `.mdc` twin | `alwaysApply` + `description` equal; body after `---` equal; dual globs present **only** when the `.md` has globs; alwaysApply-only files have **no** `globs` key. |
| `validate_command_args` | Library unknown command still warns/`ok=True`. CLI `--workspace-root` passed through. |
| Live WESP (`skipif` absent) | See §9. |

Never write extraction DBs. Never `2>/dev/null`.

---

## 9. Live smoke (detached WESP)

Extraction: `C:\tools\extractions\wesp_insider`  
Helpers imported from this repo.

```bash
# Extract: absolute DB is enough
python skills/decompiled-code-extractor/scripts/extract_function_data.py \
  "C:/tools/extractions/wesp_insider/extracted_dbs/wesp_sys_0d25567514.db" \
  --function DriverEntry --json

# Find: MUST pass workspace or tracking DB
python skills/decompiled-code-extractor/scripts/find_module_db.py \
  --module wesp.sys --json \
  --workspace-root "C:/tools/extractions/wesp_insider"
# equivalent:
python skills/decompiled-code-extractor/scripts/find_module_db.py \
  --module wesp.sys --json \
  --db "C:/tools/extractions/wesp_insider/extracted_dbs/analyzed_files.db"

# Lookup: same root
python skills/function-index/scripts/lookup_function.py DriverEntry \
  --module wesp.sys --json \
  --workspace-root "C:/tools/extractions/wesp_insider"

# Lookup without --module must not list this repo
python skills/function-index/scripts/lookup_function.py DriverEntry \
  --json --workspace-root "C:/tools/extractions/wesp_insider"

python helpers/unified_search.py \
  "C:/tools/extractions/wesp_insider/extracted_dbs/wesp_sys_0d25567514.db" \
  --query FltCloseCommunicationPort --json
```

**Pass:** JSON parses; extract `function_address != function_id`; first asm line `has_ea_prefix`; find `modules[].analysis_db_path` is `wesp_sys_0d25567514.db` (not a top-level `db_path`); lookup `function_id` loads via `get_function_by_id`.

**Not a pass:** `find_module_db.py --module wesp.sys` with no `--workspace-root`/`--db` from this checkout.

**Not in this smoke:** `discover_workspace_ipc.py`, `ipc_index_inspect.py` (overlay-only).

---

## 10. Dual-layout path rule

| Context | Skill path |
|---|---|
| Runtime cloned as `.claude/` | `.claude/skills/decompiled-code-extractor/scripts/extract_function_data.py` |
| This source checkout | `skills/decompiled-code-extractor/scripts/extract_function_data.py` |

Rules state both in one sentence; installed canonical remains `.claude/...`.

---

## 11. Out of scope

- Unregistered leftover skill dirs / `verifier` agent (`test_infrastructure_consistency` 21 fails).
- Private IPC/dispatch audit CLIs.
- Detached `discover_workspace_ipc.py` / `ipc_index_inspect.py`.
- Auto-discover detached trees from `load_function_index("wesp_sys")` with no workspace argument.
- `finding_base.load_function_record`, `load_all_functions_slim`, `re_query.py`, `explain_function.py`.

---

## 12. Implementation protocol mapping

| Step | Where |
|---|---|
| Root cause | §1 |
| Gates | §2 (portability gated on `--workspace-root` **and** discovery helpers) |
| Shared layer | `extract_payload.py`; `lookup_db_function_id`; workspace flag on name-resolve **and** `list_extracted_modules` |
| Skeptic | R1 = 3.0; R2 = 7.0; R3 = 9.0; this file is R4 |
| Tests | §8–§9 |

---

## 13. Acceptance checklist

- [ ] Extract `--json` emits v3 addresses on live v3; `null` on v1 fixture; never `function_id` as EA
- [ ] `--slice` unit + human-path tests; `START<1` is `INVALID_ARGS`
- [ ] CLI keys are **additive** over `EXTRACT_ROW_KEYS` (`status`, `db_path`, optional `slice_applied`)
- [ ] `batch_extract_function_data`, `func_to_lift_record`, and `prepare_batch_lift` include v3 keys; lifting still has `role` + `has_canary` + `dangerous_api_calls`
- [ ] `find_module_db.py --module` + `--workspace-root` (or `--db`) resolves WESP via `modules[].analysis_db_path`; `--module` alone is not that test
- [ ] Invocation guide Option B no longer invents `{db_path:...}`
- [ ] `lookup_function.py --from-file` requires `--json` and uses `emit_json`; `--skip-library` defaults off
- [ ] `lookup` / `resolve_function_file --workspace-root` without `--module` return zero modules from this checkout
- [ ] `apply_db_function_ids(..., workspace_root=)` does not use entry `db_path`
- [ ] `list_extracted_modules` / `resolve_module_dir` / `function_index_path` honor `workspace_root`
- [ ] `validate_command_args.py` has `--workspace-root`; library unknown-command contract unchanged
- [ ] Guardrails: Resolve-Before-Invoke + DB-first extract row; no new globs on the alwaysApply twin
- [ ] Invocation guide: v3 table + lookup schemas + `--workspace-root`
- [ ] `ai-scanner-orchestration.md` extract template uses `--function`/`--id --json`
- [ ] JSON Output Rule 6 untouched; Rule 7 is large-redirect
- [ ] `.mdc` twins preserve `alwaysApply` / `description`; no invented globs on alwaysApply-only files
- [ ] SKILL/reference/explain prefer `--function`; reference does not list `start_address` as extract JSON
- [ ] Live WESP extract + find + lookup as in §9
- [ ] No ledger, no `--run-dir`, no `get_imports` regression
- [ ] New tests green; pre-existing infrastructure_consistency failures unchanged

---

## 14. Skeptic log

| Rev | Score | Outcome |
|---|---|---|
| R1 | 3.0 | Completeness/portability/edge/regressions failed. No `--workspace-root`; third writer unnamed; `.mdc` `alwaysApply` untested; human `--slice` unspecified. |
| R2 | 7.0 | R1 edits applied, but fourth writer `prepare_batch_lift` unnamed; discovery helpers still import-time `EXTRACTED_CODE_DIR`; lifting would drop `has_canary`; JSON Rule 6 overwrite; alwaysApply twins gaining globs; invented `find_module_db` `{db_path}`; `--from-file` `print(json.dumps)`; helper CLIs undecided. |
| R3 | 9.0 | R2 edits applied. Left: `resolve_function_file.py` overlay-bound; `func_to_lift_record` compose would drop `dangerous_api_calls`. |
| R4 | **9.5** | R3 leftovers closed. `must_fix_before_9_5` empty. Optional pins in §15. |

---

## 15. Implementation pins (from R4 skeptic; not blocking)

These are implementable sentences. Follow them during coding; they are not new scope.

1. When `workspace_root` is set, **do not write** `_CONSOLIDATED_CACHE_FILE` / `_global_function_index.json` (plan already forbids read; overlay-only also means write-skip).
2. Pass `workspace_root` through `resolve_function_file.py` `resolve_batch` and `resolve_by_file`, not only `resolve_single`.
3. Pass `workspace_root` through `lookup_function.py` `search_functions` / substring fallback, including `resolve_module_dir`.
4. `slice_applied.end` is the **requested** END (after `START<1` / `START>END` checks). Per-field clamp of the code bodies may stop earlier when decompiled and assembly lengths differ; do not rewrite `end` to the shorter field.
5. After compose, `func_to_lift_record` keeps `or []` on existing list fields (`string_literals`, xrefs, `vtable_contexts`, `global_var_accesses`), not only `dangerous_api_calls`.
6. If `function_index_path` grows `workspace_root=`, update `tests/test_function_index_cache.py` lambdas to accept `**kwargs`.
