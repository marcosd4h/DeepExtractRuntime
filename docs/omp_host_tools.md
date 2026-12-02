# DeepExtract Host Tool Bridge (`omp_rpc_client.py`)

## Background

Without host tools, autonomous reverse-engineering agents move analysis facts across the context boundary by shelling out repeatedly or reading large `.cpp` group files to inspect a single function or cross-reference chain. The DeepExtract host-tool bridge in `.claude/helpers/omp_rpc_client.py` exposes **thirteen read-only, deterministic query tools** over `omp`'s JSON-RPC `host_tool_call` protocol so models ask targeted questions and receive bounded, structured JSON computed directly from the SQLite analysis databases (`Schema v1–v4`) and indexes.

Enable host-tool registration and background dispatch automatically on any CLI RPC run with `--host-tools` (and optional `--workspace-root <extraction_dir>` for detached extraction directories):

```bash
python .claude/helpers/omp_rpc_client.py \
  --process-cwd <extraction_dir> \
  --workspace-root <extraction_dir> \
  --host-tools \
  --event-log <frames>.jsonl \
  prompt --message "/triage adhsvc.dll" --wait-settled -- \
  omp --mode rpc --cwd <extraction_dir> \
  --session-dir <extraction_dir>/work/omp/transcripts \
  --approval-mode yolo \
  --model openrouter/z-ai/glm-5.3-flash \
  --config .claude/config/omp/profiles/general.yml
```

---

## Tool Catalog (13 Read-Only Tools)

All thirteen tools are strictly read-only, deterministic, and output-bounded. `HostToolDispatcher` allowlists only these backing scripts, threads `workspace_root` across module resolution and multi-module index queries, resolves `argv[0]` via `shutil.which` on Windows, and decodes subprocess output with UTF-8 (`encoding="utf-8", errors="replace"`). No write flags exist on any tool schema.

### 1. `function-record`

Returns decompiled code, assembly, cross-references, strings, stack frame, loop/switch metadata, and vtable contexts for one function.

- **Backing script**: `.claude/skills/decompiled-code-extractor/scripts/extract_function_data.py`
- **Parameters**: `module` (`string`, required), `function` (`string`, required), `sections` (`array` of `decompiled`, `assembly`, `xrefs`, `strings`, `vtable`; default all except `assembly`), `slice` (`string` `START:END`, optional -> `--slice`), `limit` (`integer`, reserved)
- **Argv**: `extract_function_data.py <db> --function <function> --json [--slice <slice>]`
- **DB resolution**: `resolve_module_db(runtime_dir, module, workspace_root=workspace_root)` via `find_module_db.py` (`[--workspace-root <dir>]`)
- **Output bound**: 192 KiB; oversized sections truncate cleanly with `truncated: true`

### 2. `call-edges`

Returns inbound callers and/or outbound callees of one function with `0..100` confidence annotations, vtable/indirect/CFG metadata, and multi-hop depth traversal. Direction `both` executes both backing scripts and merges results under `callers` and `callees`.

- **Backing scripts**:
  - **Inbound `callers`**: `.claude/skills/callgraph-tracer/scripts/build_call_graph.py`
  - **Outbound `callees`**: `.claude/skills/callgraph-tracer/scripts/analyze_detailed_xrefs.py`
- **Parameters**: `module` (`string`, required), `function` (`string`, required), `direction` (`enum`: `callers`, `callees`, `both`; default `both`), `depth` (`integer`, default `1`, cap `3`)
- **Argv**:
  - `callers`: `build_call_graph.py <db> --callers=<function> --max-depth <depth> --json`
  - `callees`: `analyze_detailed_xrefs.py <db> --function <function> --depth <depth> --json`
- **Output bound**: 96 KiB with independent per-side truncation caps preserving edge counts

### 3. `function-locate`

Maps a function name or substring search to its `.cpp` / `.asm` files, start address, DB-authoritative `function_id`, and library/FLIRT boilerplate tags (`WIL`, `STL`, `WRL`, `CRT`, `ETW/TraceLogging`, `FLIRT_LIB`).

- **Backing scripts**: `.claude/skills/function-index/scripts/lookup_function.py`, `.claude/skills/function-index/scripts/resolve_function_file.py`
- **Parameters**: `module` (`string`, optional), `name` (`string`, exact lookup) or `search` (`string`, substring/pattern), `app_only` (`boolean`, default `true` -> `--app-only`), `limit` (`integer`, default `20`, cap `100`)
- **Argv**: `lookup_function.py <name> [--module <module>] [--app-only] [--workspace-root <dir>] --json` (or `--search <pattern>`)
- **Output bound**: 32 KiB

### 4. `import-export`

Reports which analyzed modules export or import a function (including Schema v4 `.didat` delay-load `iat_ea` slots) and resolves PE forwarder chains.

- **Backing script**: `.claude/skills/import-export-resolver/scripts/query_function.py`
- **Parameters**: `function` (`string`, required), `direction` (`enum`: `export`, `import`, `both`; default `both`)
- **Argv**: `query_function.py --function <function> --direction <direction> [--workspace-root <dir>] --json`
- **Output bound**: 32 KiB

### 5. `security-dossier`

Builds the comprehensive pre-audit security dossier (identity, PE/load-config/GS-cookie mitigations, reachability, dangerous APIs, complexity/switches, partitioned Hex-Rays diagnostics, neighboring vtable/class context, and bounded callee summary) in one call.

- **Backing script**: `.claude/skills/security-dossier/scripts/build_dossier.py`
- **Parameters**: `module` (`string`, required), `function` (`string`, required), `callee_depth` (`integer`, default `1`, cap `2` -> `--callee-depth`)
- **Argv**: `build_dossier.py <db> --function <function> --callee-depth <n> --json`
- **Output bound**: 192 KiB; timeout 180 seconds

### 6. `com-server`

Resolves a COM server registration by CLSID or module/server name across caller integrity levels.

- **Backing script**: `.claude/skills/com-interface-analysis/scripts/resolve_com_server.py`
- **Parameters**: `server` (`string`, required), `context` (`string`, optional -> `--context`)
- **Argv**: `resolve_com_server.py <server> [--context <context>] --json`
- **Output bound**: 64 KiB

### 7. `rpc-interface`

Lists RPC interfaces registered by a module with optional NDR stub parameter signatures.

- **Backing script**: `.claude/skills/rpc-interface-analysis/scripts/resolve_rpc_interface.py`
- **Parameters**: `module` (`string`, required), `with_stubs` (`boolean`, default `false` -> `--with-stubs`)
- **Argv**: `resolve_rpc_interface.py <module> [--with-stubs] --json`
- **Output bound**: 64 KiB

### 8. `winrt-class`

Lists WinRT activation classes and server trust/privilege metadata for a module.

- **Backing script**: `.claude/skills/winrt-interface-analysis/scripts/resolve_winrt_server.py`
- **Parameters**: `module` (`string`, required), `context` (`string`, optional -> `--context`)
- **Argv**: `resolve_winrt_server.py <module> [--context <context>] --json`
- **Output bound**: 64 KiB

### 9. `unified-search`

Searches `name`, `signature`, `string`, `api`, `dangerous`, `class`, and `export` dimensions of a module DB in a single query.

- **Backing script**: `.claude/helpers/unified_search.py`
- **Parameters**: `module` (`string`, required), `query` (`string`, required), `dimensions` (`string`, default `string,api,dangerous`), `limit` (`integer`, default `25`, cap `100`), `mode` (`enum`: `substring`, `regex`, `fuzzy`; default `substring`)
- **Argv**: `unified_search.py <db> --query <query> --dimensions <dims> --limit <n> --mode <mode> --json`
- **Output bound**: 96 KiB

### 10. `entrypoint-rank`

Ranks module entry points (exports, RPC/COM/WinRT handlers, TLS callbacks, vtable methods) by attack-surface value, or scores a specific function.

- **Backing script**: `.claude/skills/map-attack-surface/scripts/rank_entrypoints.py`
- **Parameters**: `module` (`string`, required), `function` (`string`, optional), `top` (`integer`, default `20`, cap `100`), `min_score` (`number`, optional), `depth` (`integer`, default `10`, cap `15`)
- **Argv**: `rank_entrypoints.py <db> --top <n> --depth <n> [--function <f>] [--min-score <s>] --json`
- **Output bound**: 96 KiB

### 11. `function-classify`

Returns the purpose category, interest score, and structural signals for a single function (lightweight alternative to `security-dossier` during broad triage waves).

- **Backing script**: `.claude/skills/classify-functions/scripts/classify_function.py`
- **Parameters**: `module` (`string`, required), `function` (`string`, required)
- **Argv**: `classify_function.py <db> --function <function> --json`
- **Output bound**: 32 KiB

### 12. `com-methods`

Enumerates COM methods exposed by a module or CLSID, optionally filtered to one interface with pseudo-IDL output.

- **Backing script**: `.claude/skills/com-interface-analysis/scripts/enumerate_com_methods.py`
- **Parameters**: `server` (`string`, required), `interface` (`string`, optional), `pseudo_idl` (`boolean`, default `false`)
- **Argv**: `enumerate_com_methods.py <server> [--interface <i>] [--show-pseudo-idl] --json`
- **Output bound**: 96 KiB

### 13. `winrt-methods`

Enumerates WinRT methods exposed by a module or runtime class, optionally filtered to one interface with pseudo-IDL output.

- **Backing script**: `.claude/skills/winrt-interface-analysis/scripts/enumerate_winrt_methods.py`
- **Parameters**: `server` (`string`, required), `interface` (`string`, optional), `pseudo_idl` (`boolean`, default `false`)
- **Argv**: `enumerate_winrt_methods.py <server> [--interface <i>] [--show-pseudo-idl] --json`
- **Output bound**: 96 KiB

---

## Wire Contract & Dispatcher Lifecycle

1. **Registration (`set_host_tools`)**: When `--host-tools` is passed to `omp_rpc_client.py` (or `dispatcher.register()` is called in Python), `HostToolDispatcher` sends a single `set_host_tools` frame containing all thirteen JSON Schema definitions (`readsSkillUris: false`) immediately after `negotiate_protocol` and verifies that `omp` accepted all thirteen tool names.
2. **Bounded Worker Execution**: Inbound `host_tool_call` requests are dispatched to worker threads gated by a 4-permit semaphore (excess concurrent calls return `BUSY` immediately rather than unboundedly spawning Python processes).
3. **Progress & Cancellation**: Slow tool calls emit `host_tool_update` progress ticks every 5 seconds. Inbound `host_tool_cancel` frames terminate the matching subprocess immediately.
4. **Structured Results & Error Codes**: Replies use `host_tool_result` with `{content: [{type: "text", text: <json>}]}` on success, or `isError: true` with structured `{code, message}` on failure (`UNKNOWN_TOOL`, `INVALID_ARGS`, `TIMEOUT`, `SPAWN_FAILED`, `SCRIPT_ERROR`, `PART_FAILED`, `BUSY`). A hard 256 KiB global safety cap guards all replies after per-tool truncation.
5. **Clean Shutdown**: `main()` wraps prompt execution in `try ... finally: dispatcher.stop()` so background worker threads and child processes always terminate cleanly before the RPC session closes.

---

## Programmatic Python Usage

```python
from pathlib import Path
from helpers.omp_rpc_client import OmpRpcClient, HostToolDispatcher

runtime_dir = Path("C:/code/github/DeepExtractRuntime")
workspace_root = Path("C:/extractions/target_bins")

with OmpRpcClient(
    ["omp", "--mode", "rpc", "--cwd", str(workspace_root), "--approval-mode", "yolo",
     "--model", "openrouter/z-ai/glm-5.3-flash"],
    cwd=workspace_root,
) as client:
    dispatcher = HostToolDispatcher(client, runtime_dir=runtime_dir, workspace_root=workspace_root)
    dispatcher.register()
    dispatcher.start()
    try:
        res = client.prompt_and_wait("Use call-edges and security-dossier to inspect adhsvc.dll!DllMain.", wait_settled=True)
    finally:
        dispatcher.stop()
```

---

## File Index

- `.claude/docs/omp_host_tools.md` (this document)
- `.claude/helpers/omp_rpc_client.py` (`resolve_module_db`, `build_tool_argv`, `build_tool_argv_list`, `run_host_tool`, `HostToolDispatcher`)
- `.claude/tests/test_omp_rpc_client.py` (unit test matrix)
- `.claude/docs/omp_rpc_integration.md` (JSON-RPC v2 wire contract and model profiles)
- `.claude/docs/omp_external_agent_runbook.md` (operator runbook)
