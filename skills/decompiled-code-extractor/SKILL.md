---
name: decompiled-code-extractor
description: Extract function data from DeepExtractIDA analysis databases -- decompiled C++, raw x64 assembly, signatures, string literals, xrefs, vtable contexts, global variable accesses, stack frames, and loop analysis. Use when you need to locate a module's analysis database, list or search functions within it, or extract all data for a specific function. This is the foundational data-access skill that other skills depend on.
cacheable: false
depends_on: []
---

# Decompiled Code Extractor

## Purpose

Extract structured function data from DeepExtractIDA analysis databases.
This skill provides the core scripts for locating module databases,
listing and searching functions, and extracting complete per-function
records. It is the foundational data-access layer that nearly every other
skill depends on.

The scripts do not perform any analysis, lifting, or rewriting. They
are purely data retrieval tools.

## When NOT to Use

- Classifying functions by purpose or triaging a module -- use **classify-functions**
- Understanding what a function does (explanation, not raw data) -- use **re-analyst** or `/explain`
- Tracing call chains or cross-module execution paths -- use **callgraph-tracer**
- Scanning for vulnerabilities in extracted code -- use **ai-memory-corruption-scanner** or **ai-logic-scanner**
- Lifting or rewriting decompiled code to readable C++ -- use the **code-lifter** agent

## Data Sources

### Finding a Module DB

```bash
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py --list --json
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py --module appinfo.dll --json
# detached extraction:
# find_module_db.py --module appinfo.dll --json --workspace-root <extraction>
```

### Locating the Target Function

Functions come from two sources:

**1. Generated .cpp files** in `extracted_code/{module}/`:

- Class methods: `{module}_{ClassName}_group_{N}.cpp`
- Standalone: `{module}_standalone_group_{N}.cpp`
- Each function has a comment header: `// Function Name:`, `// Mangled Name:`, `// Function Signature (Extended):`, `// Function Signature:`

**2. SQLite databases** in `extracted_dbs/` (preferred -- contains assembly):

- Use the utility scripts in `scripts/` to extract function data
- Each function record has `decompiled_code`, `assembly_code`, signatures, xrefs, strings, and more

**3. Function index** (fastest): `python .claude/skills/function-index/scripts/lookup_function.py <name> --json` resolves the function name to its `.cpp` path across all modules. Add `--workspace-root <extraction>` when the extraction is not this overlay. After lookup, extract with `--id`. Use `--app-only` to skip library boilerplate.

**4. Unified search** (broadest): When you don't know whether the target is a function name, string literal, API call, or class name, use the unified search to check all dimensions at once:

```bash
python .claude/helpers/unified_search.py <db_path> --query "CreateProcess"
# Searches: function names, signatures, strings, APIs, classes, exports
# Returns: grouped results by match dimension with function IDs
```

## Utility Scripts

Pre-built scripts in the `scripts/` subdirectory handle all DB extraction. **Execute these** instead of writing inline Python.

All scripts auto-resolve workspace root and `.claude/helpers/` imports. Run from the workspace root directory.

### find_module_db.py -- Map Module Name to Analysis DB (Start Here)

```bash
# Find DB for a specific module (machine: --json)
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py --module appinfo.dll --json

# List all analyzed modules
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py --list --json

# Search by extension
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py --ext .dll --json

# Detached extraction ( --module alone is not enough )
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py --module appinfo.dll --json --workspace-root <extraction>
```

`--json` is `emit_json_list("modules", [{file_name, file_extension, status, analysis_db_path}])`. There is **no** top-level `db_path`. Take `modules[0].analysis_db_path` and prefix `extracted_dbs/` under the extraction root.

### list_functions.py -- List or Search Functions in a Module DB

```bash
# List all functions
python .claude/skills/decompiled-code-extractor/scripts/list_functions.py extracted_dbs/appinfo_dll_e98d25a9e8.db --json

# Search by name pattern with signatures
python .claude/skills/decompiled-code-extractor/scripts/list_functions.py extracted_dbs/appinfo_dll_e98d25a9e8.db --search "Check" --with-signatures --json

# Only functions with decompiled code
python .claude/skills/decompiled-code-extractor/scripts/list_functions.py extracted_dbs/cmd_exe_6d109a3a00.db --has-decompiled --json
```

### extract_function_data.py -- Extract All Data for a Function

```bash
# By function name (preferred: --function)
python .claude/skills/decompiled-code-extractor/scripts/extract_function_data.py extracted_dbs/appinfo_dll_e98d25a9e8.db --function AiCheckSecureApplicationDirectory --json

# By function ID (from list_functions.py output)
python .claude/skills/decompiled-code-extractor/scripts/extract_function_data.py extracted_dbs/appinfo_dll_e98d25a9e8.db --id 124

# Search for functions matching a pattern
python .claude/skills/decompiled-code-extractor/scripts/extract_function_data.py extracted_dbs/cmd_exe_6d109a3a00.db --search "BatLoop"
```

| Field | Notes |
|-------|-------|
| `decompiled_code`, `assembly_code` | Bodies. Wrong names `decompiled` / `assembly` / `code` come back empty. |
| `outbound_xrefs`, `inbound_xrefs` | Wrong name `xrefs` is empty. |
| `string_literals` | Wrong name `strings` is empty. |
| `function_name`, `function_id`, `mangled_name` | IDs from the analysis DB |
| `function_signature`, `function_signature_extended` | |
| `vtable_contexts`, `global_var_accesses`, `stack_frame`, `loop_analysis` | |
| `function_address`, `function_end_address`, `function_size`, `function_flags` | v3; `null` on v1 / migrated NULL. Never treat `function_id` as an EA. |
| `db_path` | CLI extra (absolute analysis DB) |
| `slice_applied` | Only with `--slice START:END` (1-indexed inclusive). `START < 1` is `INVALID_ARGS`. |

v3 assembly lines typically have an EA prefix. `start_address` / `function_address_column_present` are FunctionRecord internals, not extract `--json` keys.

| Wrong name | Correct name |
|------------|--------------|
| `assembly` | `assembly_code` |
| `decompiled` / `code` | `decompiled_code` |
| `xrefs` | `outbound_xrefs` or `inbound_xrefs` |
| `strings` | `string_literals` |

## Workflows

### Workflow 1: "Extract all data for a specific function"

Extraction Progress:
- [ ] Step 1: Locate the module database
- [ ] Step 2: Find the target function
- [ ] Step 3: Extract full function data

**Step 1**: Locate the module database.

```bash
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py --module <module_name> --json
# detached: add --workspace-root <extraction>
```

**Step 2**: Find the target function by name or search pattern.

```bash
python .claude/skills/decompiled-code-extractor/scripts/list_functions.py <db_path> --search "<pattern>" --json
```

**Step 3**: Extract the full function record.

```bash
python .claude/skills/decompiled-code-extractor/scripts/extract_function_data.py <db_path> --function <function_name> --json
# class / ID list: agents/code-lifter/scripts/batch_extract.py <db_path> --class ClassName --json
```

### Workflow 2: "List all functions in a module"

- [ ] Step 1: Locate the module database
- [ ] Step 2: List functions with optional filtering

**Step 1**: Locate the module database.

```bash
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py --module <module_name> --json
```

**Step 2**: List all functions, optionally filtering to those with decompiled code.

```bash
python .claude/skills/decompiled-code-extractor/scripts/list_functions.py <db_path> --has-decompiled --json
```

### discover_workspace_ipc.py -- Discover Workspace IPC Servers

Intersect overlay workspace modules with the COM, RPC, and WinRT indexes to find
which modules implement IPC servers. Overlay-relative only -- do not use for a
detached extraction (no `--workspace-root`).

```bash
python .claude/skills/decompiled-code-extractor/scripts/discover_workspace_ipc.py --json
python .claude/skills/decompiled-code-extractor/scripts/discover_workspace_ipc.py --type com --json
python .claude/skills/decompiled-code-extractor/scripts/discover_workspace_ipc.py --type rpc --type winrt --json
```

## Direct Helper Module Access

For advanced queries not covered by the scripts, use the `.claude/helpers/` Python modules directly:

```python
from helpers import open_individual_analysis_db, open_analyzed_files_db

# Custom queries on individual DB
with open_individual_analysis_db("extracted_dbs/module_hash.db") as db:
    db.search_functions_by_signature("%keyword%")
    db.get_function_by_mangled_name("?Name@@...")
    db.get_file_info()  # binary metadata (imports, exports, sections)
```

See [reference.md](reference.md) for full API details.

## Integration with Other Skills

| Task | Recommended Skill |
|------|-------------------|
| Classify extracted functions by purpose | classify-functions |
| Trace call graphs from extracted functions | callgraph-tracer |
| Reconstruct struct types from extracted code | reconstruct-types |
| Lift extracted functions to clean code | batch-lift |

## Performance

| Operation | Typical Time | Notes |
|-----------|-------------|-------|
| Extract function data | ~1-2s | Single function DB lookup |
| List/search functions | ~1-3s | Index-based when available |
| Find module DB | <1s | Tracking DB lookup |

## Additional Resources

- For detailed technical reference (DB fields, query patterns), see [reference.md](reference.md)
- For DB schema and JSON field formats, see [data_format_reference.md](../../docs/data_format_reference.md)
- For file_info.json schema, see [file_info_format_reference.md](../../docs/file_info_format_reference.md)
- For IDA conventions and analysis patterns, see [ida_conventions_reference.md](../../docs/ida_conventions_reference.md)
