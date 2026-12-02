# omp Complete Reference

This reference concatenates the four DeepExtractRuntime omp (oh-my-pi) documents verbatim in operating order: external agent runbook, JSON-RPC integration contract, host tool bridge, and wrapper/hooks bridge reference.

---

# Driving DeepExtractRuntime Workflows Through `omp`

## Scope

This runbook guides operators and external orchestrator agents that drive [oh-my-pi](https://github.com/can1357/oh-my-pi) (`omp`) sessions against a DeepExtract extraction workspace. It covers prerequisites, interactive/print vs JSON-RPC launch paths, the public slash-command workflow catalog, long-run supervision, scratchpad grind loops, recovery, and troubleshooting.

Companion documents:
- [omp.md](omp.md) — `bin/deepextract-omp` / `bin/deepextract-omp.cmd` wrapper, `.omp/.deepextract_runtime.json`, Windows NTFS junctions, provider setup, and the `hooks.json` bridge.
- [omp_rpc_integration.md](omp_rpc_integration.md) — JSON-RPC v2 wire protocol, `OmpRpcClient`, secret gap-fill, and public model profiles (`general.yml`, `vr-flow.yml`, `openrouter-ds41-flash.yml`, `openrouter-glm53-flash.yml`).
- [omp_host_tools.md](omp_host_tools.md) — The 13 read-only DeepExtract host tools served over `host_tool_call`.

---

## Prerequisites

1. **Runtime & `omp` CLI**: Python 3.10+ (`pyyaml>=6.0` when using a custom `models.yml`) and `omp` (`@oh-my-pi/pi-coding-agent`) on `PATH`.
2. **Provider API Key**: Export `OPENROUTER_API_KEY` (or another key in `DEFAULT_SECRET_KEYS`: `OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `FIREWORKS_API_KEY`) in the environment or in `<agent_dir>/config/secrets.env` (gitignored).
3. **Workspace Preparation**:
   - In an installed `.claude/` overlay workspace, `omp` discovers `.claude/commands/*.md` and `.claude/skills/*/SKILL.md`, while `deepextract-omp` links `.omp/rules`, `.omp/agents`, and `.omp/extensions/claude-hooks-bridge.ts`.
   - In a standalone detached extraction directory (no `.claude/` folder), `deepextract-omp` also links `.omp/commands` and `.omp/skills` and writes `.omp/.deepextract_runtime.json`.
   - Before running raw `--mode rpc` sessions via `omp_rpc_client.py`, run `--prepare-only` once so `.omp/` links and the hooks bridge exist:
     ```bash
     python .claude/bin/deepextract-omp --prepare-only --project <output_root>
     ```

---

## Launch Paths

### 1. Wrapper Path (Interactive TUI or Single-Shot Print Mode)

```bash
# POSIX / macOS / Linux
python .claude/bin/deepextract-omp --project <output_root> -- \
  --model openrouter/z-ai/glm-5.3-flash \
  --config .claude/config/omp/profiles/general.yml \
  -p "Run the DeepExtract /triage workflow for <module>."

# Windows PowerShell / CMD
.\.claude\bin\deepextract-omp.cmd --project <output_root> -- `
  --model openrouter/z-ai/glm-5.3-flash `
  --config .claude/config/omp/profiles/general.yml `
  -p "Run the DeepExtract /triage workflow for <module>."
```

Omit `-p` for an interactive terminal session.

### 2. Supervised JSON-RPC Path (With 13 Host Tools Enabled)

```bash
python .claude/helpers/omp_rpc_client.py \
  --process-cwd <output_root> \
  --workspace-root <output_root> \
  --host-tools \
  --event-log <output_root>/work/omp/transcripts/events.jsonl \
  prompt --message "/triage <module>" \
  --wait-settled -- \
  omp --mode rpc --cwd <output_root> \
  --session-dir <output_root>/work/omp/transcripts \
  --approval-mode yolo \
  --model openrouter/z-ai/glm-5.3-flash \
  --config .claude/config/omp/profiles/general.yml
```

Wrapper options precede `--`; raw `omp` server arguments follow `--`. Passing `--host-tools` registers all 13 read-only DeepExtract tools (`function-record`, `call-edges`, `function-locate`, `import-export`, `security-dossier`, `com-server`, `rpc-interface`, `winrt-class`, `unified-search`, `entrypoint-rank`, `function-classify`, `com-methods`, `winrt-methods`) and `--workspace-root` scopes DB/index resolution cleanly for detached extraction directories.

---

## Public Workflow Catalog

Each row maps an analysis goal to its public slash command in `commands/`, the recommended profile in `config/omp/profiles/`, and the primary output artifacts:

| Goal | Slash Command | Profile | Primary Artifacts |
| --- | --- | --- | --- |
| Module orientation, classification & attack surface | `/triage <module>` | `general` | Triage summary & cached classification in `.claude/cache/` |
| Deep function explanation | `/explain <module> <function>` | `general` | Structured explanation grounded in decompiled C++ & assembly |
| Cross-dimensional search | `/search <module> <term>` | `general` | Ranked matches across names, strings, APIs, classes, exports |
| Call graph & reachability analysis | `/callgraph <module> [function]` | `general` | Call topology, SCCs, and shortest-path chains |
| Function cross-reference deep dive | `/xref <module> <function>` | `general` | Inbound callers (`build_call_graph.py`) & outbound callees (`analyze_detailed_xrefs.py`) |
| PE import/export & forwarder resolution | `/imports <module_or_func>` | `general` | Module suppliers/consumers & delay-load `.didat` resolution |
| Struct, class & vtable reconstruction | `/reconstruct-types <module> [class]` | `general` | Reconstructed C/C++ headers from x64 assembly & MSVC RTTI |
| C++ class batch lifting | `/lift-class <module> <class>` | `general` | Clean lifted C++ methods tracked via session scratchpad |
| Comprehensive 10-section RE report | `/full-report <module>` | `general` | Architecture & security report bundle |
| Single-function security audit | `/audit <module> <function>` | `vr-flow` | Pre-audit security dossier + verified audit findings |
| Batch top-entry-point security audit | `/batch-audit <module>` | `vr-flow` | Ranked entry-point dossiers & consolidated audit results |
| Unified vulnerability scan campaign | `/scan <module>` | `vr-flow` | Merged memory, logic, and taint findings + skeptic verdicts |
| AI memory corruption scan | `/memory-scan <module>` | `vr-flow` | Memory safety report + `.findings.json` companion |
| AI logic vulnerability scan | `/ai-logical-bug-scan <module>` | `vr-flow` | Auth/state/ACL logic findings + `.findings.json` companion |
| Backward/forward taint analysis | `/taint <module> [function]` | `vr-flow` | Trust-boundary source-to-sink taint paths |
| RPC interface & stub security audit | `/rpc <module>` | `vr-flow` | RPC interface topology, NDR stubs, security callbacks |
| COM server & vtable audit | `/com <module>` | `vr-flow` | COM CLSID risk tiers, SDDL permissions, pseudo-IDL |
| WinRT server & activation audit | `/winrt <module>` | `vr-flow` | WinRT class trust levels, activation contexts, methods |
| Hypothesis-driven bug-hunt planning | `/hunt-plan <module>` | `vr-flow` | Prioritized vulnerability hypotheses & investigation plan |
| Execute planned bug-hunt hypotheses | `/hunt-execute <module>` | `vr-flow` | Tested hypotheses with code/assembly verification |
| Cross-module finding prioritization | `/prioritize` | `vr-flow` | Deduplicated, exploitability-ranked findings across modules |
| Cross-module comparison & diffing | `/compare-modules`, `/diff`, `/compare-scans` | `general` | Feature/function diffs and scan regression reports |
| Headless YAML batch pipeline | `/pipeline <yaml>` | `general` | Batch manifest and per-module run outputs |
| Workspace health, runs & cache inspection | `/health`, `/runs`, `/cache-manage` | `general` | DB/index integrity status, workspace run history, cache stats |

---

## Five-Step Driving Loop

1. **Send**: Dispatch one workflow prompt at a time. Inspect `response.data.agentInvoked` (`false` indicates a local command that completed immediately).
2. **Observe**: Tail the `--event-log` JSONL stream for `message_update` (`thinking_delta`, `text_delta`, `toolcall_delta`), `tool_execution_*`, and subagent wave events. Track token consumption via `usage.totalTokens` on `message_end`.
3. **Assess**: Read `prompt_result` (`status`, `agentInvoked`, `sessionSettled`, `error`). Retryable upstream HTTP/rate-limit errors are handled automatically by the profile `retry` configuration; non-retryable auth (`401`) or schema errors require operator action.
4. **Steer or Settle**: Use `steer` to redirect a drifting turn or `follow_up` to queue the next step. Always wait for `session_settled` (or `get_state.isSettled == true`) before closing the RPC client so background subagent waves finish writing artifacts.
5. **Collect**: Read durable JSON/Markdown outputs from `.claude/workspace/`, `.claude/cache/`, or `extracted_code/` rather than scraping chat summaries.

### Grind-Loop Scratchpads

Multi-step workflows (`/lift-class`, `/full-report`, `/batch-audit`, `/scan`) track per-item progress in `.claude/hooks/scratchpads/{session_id}.md` (resolved via `helpers.session_utils.scratchpad_path(session_id, agent_dir=layout.agent_dir)`). When `session_stop` fires with unchecked `[ ]` items and no `Status: BLOCKED` / `Status: DONE` marker, `hooks/grind-until-done.py` returns a continuation signal (`continue: true`) so `omp` resumes until every checklist item is completed or explicitly blocked.

---

## Recovery & Cost Control

- **Model tiering**: Use `openrouter/z-ai/glm-5.3-flash` (`general.yml`) for fast orientation, explanation, and structural mapping; use `openrouter/deepseek/deepseek-v4.1-flash` (`vr-flow.yml`, `--thinking high`) for adversarial vulnerability scanning and skeptic verification.
- **Host tools over raw file reads**: Enable `--host-tools` so agents fetch exact function records (`--slice START:END`), inbound callers (`build_call_graph.py`), and outbound callees (`analyze_detailed_xrefs.py`) instead of reading whole `.cpp` group files.
- **Abort & Resume**: Use `abort` / `abort_and_prompt` to interrupt stalled turns, and `switch_session` against `<output_root>/work/omp/transcripts/` to resume prior sessions.

---

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `Model "<id>" not found` | Typo in `provider/model-id` or custom `models.yml` not loaded via `PI_CODING_AGENT_DIR`. | Use exact IDs (`openrouter/z-ai/glm-5.3-flash`, `openrouter/deepseek/deepseek-v4.1-flash`) or run via `deepextract-omp` to install `.omp/models.yml`. |
| `401` authentication error (`retryable=False`) | Missing or invalid provider key in environment / `config/secrets.env`. | Verify `OPENROUTER_API_KEY` (or matching provider key) is set and non-empty. |
| Turn blocks indefinitely without `prompt_result` | Unanswered blocking request (`host_tool_call`, `host_uri_request`, or `extension_ui_request` `select`/`confirm`/`input`). | Pass `--host-tools` on `omp_rpc_client.py` (or drain and reply to requests programmatically) and `--approval-mode yolo`. |
| Detached workspace host tool fails with `DB_NOT_FOUND` | `--workspace-root` was omitted when running from an external runtime checkout. | Pass `--workspace-root <output_root>` alongside `--process-cwd <output_root>`. |
| Grind loop stops early without continuing | `.omp/` hooks bridge was not prepared before a raw `--mode rpc` run, or scratchpad session ID mismatches. | Run `deepextract-omp --prepare-only --project <output_root>` once and write scratchpads to `.claude/hooks/scratchpads/{session_id}.md`. |

---

# External Agent Integration with `omp` over JSON-RPC

## Background

DeepExtractRuntime ships its analysis skills, agents, slash commands, rules, and helper libraries in the runtime tree (`.claude/` in an overlay workspace, or a standalone checkout linked via `.omp/.deepextract_runtime.json`). Autonomous external orchestrators can drive multi-turn reverse-engineering and vulnerability-research workflows headlessly through `omp`'s stdio JSON-RPC v2 interface (`omp --mode rpc`).

This specification defines the RPC launch contract, four-stage session lifecycle, command surface, public model profiles (`general.yml`, `vr-flow.yml`, `openrouter-ds41-flash.yml`, and `openrouter-glm53-flash.yml`), secret handling, and the standard-library Python client/dispatcher in `.claude/helpers/omp_rpc_client.py`.

---

## Launch Contract

Prepare `.omp/` discovery links and the hooks bridge once for the target project, then spawn one `omp --mode rpc` child process per session:

```bash
# Step 1: Prepare .omp/ links, .deepextract_runtime.json, and hooks bridge once
python .claude/bin/deepextract-omp --prepare-only --project <project_root>

# Step 2: Run supervised RPC session via omp_rpc_client.py
python .claude/helpers/omp_rpc_client.py \
  --process-cwd <project_root> \
  --workspace-root <project_root> \
  --host-tools \
  --event-log <project_root>/work/omp/transcripts/events.jsonl \
  prompt --message "/triage <module>" --wait-settled -- \
  omp --mode rpc \
  --cwd <project_root> \
  --session-dir <project_root>/work/omp/transcripts \
  --approval-mode yolo \
  --model openrouter/z-ai/glm-5.3-flash \
  --config .claude/config/omp/profiles/general.yml
```

Key flag semantics:

- `--mode rpc`: Starts the stdio JSONL RPC server with no TUI.
- `--cwd <project_root>`: Sets the project root for `.omp/` / `.claude/` command, skill, rule, and extension discovery.
- `--session-dir <dir>`: Persists session JSONL transcripts under `<project_root>/work/omp/transcripts/`.
- `--approval-mode yolo`: Enables unattended execution while preserving explicit `deny` rules in `tools.approval` and `bash.patterns`.
- `--model <provider/model-id>`: Pins an exact catalog model ID (never rely on fuzzy bare model names in automation).
- `--config <profile.yml>`: Applies role assignments, thinking defaults, and retry/fallback chains in order.
- `--workspace-root <dir>` (wrapper flag): Directs all 13 DeepExtract host tools (`resolve_module_db`, `lookup_function.py`, `query_function.py`, etc.) to resolve databases and indexes from `<dir>` even when the runtime lives in a separate checkout.
- `--host-tools` (wrapper flag): Registers all 13 read-only DeepExtract host tools via `set_host_tools` after protocol negotiation and runs `HostToolDispatcher` for the life of the command.

On Windows, `omp_rpc_client.py` resolves `argv[0]` (`omp` / `omp.cmd`) via `shutil.which` before `subprocess.Popen` and opens all stdio pipes in UTF-8 (`encoding="utf-8", errors="replace"`).

---

## Session Lifecycle

Each RPC session progresses through four states: **start**, **prompt**, **yield**, and **settle**.

1. **Start & Protocol v2 Negotiation**:
   - The first stdout frame from `omp` is `ready` (`protocolVersion`, `supportedProtocolVersions`, `maxFrameBytes`, `maxReassembledFrameBytes`).
   - When `2` is advertised with the standard `1 MiB` frame / `64 MiB` reassembly ceilings, `OmpRpcClient` immediately sends `{"id": ..., "type": "negotiate_protocol", "protocolVersion": 2}` so payloads larger than 1 MiB stream as validated base64 `rpc_chunk` sequences (`chunkId`, `index`, `count`, `byteLength`, `data`).
2. **Prompt**:
   - Commands are flat JSON objects (`{"id": "req-1", "type": "prompt", "message": "/triage adhsvc.dll"}` — no `method`/`params` wrapper).
   - `omp` acknowledges acceptance with `{"type": "response", "id": "req-1", "command": "prompt", "success": true, "data": {"agentInvoked": true}}`.
3. **Yield (`prompt_result`)**:
   - When the turn finishes, `omp` emits `prompt_result` matching the command `id` with `status` (`completed`, `aborted`, or `error`), `agentInvoked`, `sessionSettled`, and optional structured `error`.
   - If `agentInvoked` is `false` (local slash command), no `prompt_result` follows.
4. **Settle (`session_settled`)**:
   - Background subagents or async jobs may continue briefly after `prompt_result` when `sessionSettled` is `false`.
   - `--wait-settled` (or `prompt_and_wait(..., wait_settled=True)`) waits until `session_settled` arrives or `get_state.isSettled` is `true` before tearing down the process.

---

## Core RPC Commands

### Prompting & Session Control
- `prompt {message, images?, streamingBehavior?}` — Start a turn or inject into an active turn (`streamingBehavior`: `"steer"` or `"followUp"`).
- `steer {message}` / `follow_up {message}` — Explicit mid-turn steering or queuing.
- `abort` / `abort_and_prompt {message}` — Cancel active generation and tool runners.
- `new_session`, `open_session {sessionDir}`, `switch_session {sessionPath}`, `get_messages_page` — Session lifecycle and cursor-paged transcript inspection.

### Observation & Tuning
- `get_state` — Inspect active model, thinking level, `isStreaming`, `isSettled`, `hasPendingAsyncWork`, and context token usage.
- `set_model`, `set_thinking_level` (`off`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`) — Dynamic model and reasoning control.
- `get_session_stats`, `set_event_filter`, `compact` — Telemetry, bandwidth filtering, and context compaction.

### Host Capabilities & Subagents
- `set_host_tools {tools[]}` — Register host-backed tools answered via `host_tool_call` -> `host_tool_result` / `host_tool_update` (see [omp_host_tools.md](omp_host_tools.md)).
- `set_subagent_subscription` (`"off"` | `"progress"` | `"events"`), `get_subagents`, `get_subagent_messages` — Observe multi-agent scanner and skeptic waves in real time.

---

## Public Model Profiles (`config/omp/profiles/`)

Four public profile overlays ship under `.claude/config/omp/profiles/`. None of these files contain credentials.

### `general.yml` — Triage, Explanation, Classification, and Architecture Reports

Optimized for fast, high-throughput reverse engineering (`/triage`, `/explain`, `/callgraph`, `/reconstruct-types`, `/full-report`) using GLM 5.3 Flash via OpenRouter with automatic fallback to DeepSeek v4.1 Flash:

```yaml
modelRoles:
  default: openrouter/z-ai/glm-5.3-flash
  smol: openrouter/z-ai/glm-5.3-flash

defaultThinkingLevel: high

tools:
  approvalMode: yolo

async:
  enabled: true
bash:
  autoBackground:
    enabled: true

retry:
  enabled: true
  maxRetries: 5
  baseDelayMs: 500
  maxDelayMs: 120000
  modelFallback: true
  fallbackRevertPolicy: cooldown-expiry
  fallbackChains:
    default:
      - openrouter/z-ai/glm-5.3-flash
      - openrouter/deepseek/deepseek-v4.1-flash
```

### `vr-flow.yml` — Vulnerability Scanning, Taint Tracing, and Skeptic Verification

Configured for deep multi-phase vulnerability research (`/scan`, `/memory-scan`, `/ai-logical-bug-scan`, `/taint`, `/audit`, `/hunt-plan`, `/hunt-execute`) using DeepSeek v4.1 Flash with high reasoning effort and fallback to GLM 5.3 Flash:

```yaml
modelRoles:
  default: openrouter/deepseek/deepseek-v4.1-flash
  smol: openrouter/deepseek/deepseek-v4.1-flash

defaultThinkingLevel: high

tools:
  approvalMode: yolo

async:
  enabled: true
bash:
  autoBackground:
    enabled: true

retry:
  enabled: true
  maxRetries: 5
  baseDelayMs: 500
  maxDelayMs: 120000
  modelFallback: true
  fallbackRevertPolicy: cooldown-expiry
  fallbackChains:
    default:
      - openrouter/deepseek/deepseek-v4.1-flash
      - openrouter/z-ai/glm-5.3-flash
```

### `openrouter-ds41-flash.yml` and `openrouter-glm53-flash.yml` — Single-Model Pinned Profiles

Pinned single-provider profiles (`openrouter/deepseek/deepseek-v4.1-flash` and `openrouter/z-ai/glm-5.3-flash`, respectively) with `defaultThinkingLevel: high`, `tools.approvalMode: yolo`, `async.enabled: true`, `bash.autoBackground.enabled: true`, and `retry.maxRetries: 5` (without cross-model `modelFallback`), suitable for deterministic single-model benchmarking and regression verification.

---

## Secrets Handling

Provider credentials live strictly in environment variables or an unversioned `secrets.env` file (`--secrets-file`, defaulting to `<agent_dir>/config/secrets.env`; disable with `--no-secrets`). Only `DEFAULT_SECRET_KEYS` are gap-filled into the child process environment when unset:

- `OPENROUTER_API_KEY`
- `ANTHROPIC_API_KEY`
- `OPENAI_API_KEY`
- `GEMINI_API_KEY`
- `DEEPSEEK_API_KEY`
- `FIREWORKS_API_KEY`

Existing process environment variables always take precedence over `secrets.env`. Literal API keys are never written to `models.yml`, profile YAML files, launch logs, or transcripts.

---

## Verification Checklist

1. **In-process framing & chunking self-test (no `omp` binary required)**:
   ```bash
   python .claude/helpers/omp_rpc_client.py --self-test
   ```
2. **Unit test suite**:
   ```bash
   cd .claude && python -m pytest tests/test_omp_rpc_client.py tests/test_deepextract_omp.py tests/test_omp_claude_hooks_bridge.py -v
   ```
3. **Live RPC + Host Tools smoke test**:
   ```bash
   python .claude/bin/deepextract-omp --prepare-only --project <project_root>
   python .claude/helpers/omp_rpc_client.py \
     --process-cwd <project_root> \
     --workspace-root <project_root> \
     --host-tools \
     prompt --message "Use deepextract host tools to summarize exports of <module>." --wait-settled -- \
     omp --mode rpc --cwd <project_root> --approval-mode yolo \
     --model openrouter/deepseek/deepseek-v4.1-flash
   ```

---

## File Index

- `.claude/docs/omp_rpc_integration.md` (this document)
- `.claude/docs/omp_host_tools.md` (13 read-only host tools)
- `.claude/docs/omp_external_agent_runbook.md` (operator runbook)
- `.claude/docs/omp.md` (`deepextract-omp` launcher and hooks bridge)
- `.claude/helpers/omp_rpc_client.py` (JSON-RPC v2 client and `HostToolDispatcher`)
- `.claude/config/omp/profiles/general.yml`
- `.claude/config/omp/profiles/vr-flow.yml`
- `.claude/config/omp/profiles/openrouter-ds41-flash.yml`
- `.claude/config/omp/profiles/openrouter-glm53-flash.yml`
- `.claude/config/omp/models.yml.example`

---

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

---

# oh-my-pi (`omp`) Support for DeepExtractRuntime

## Purpose

`bin/deepextract-omp` (and `bin/deepextract-omp.cmd` on Windows) starts [oh-my-pi](https://github.com/can1357/oh-my-pi) (`omp`) with the DeepExtract analysis runtime attached. The wrapper resolves the workspace layout, links runtime discovery directories into `<project>/.omp/`, writes `<project>/.omp/.deepextract_runtime.json`, installs the lifecycle hooks bridge, validates optional OpenAI-compatible `models.yml` provider definitions, and persists session transcripts under `<project>/work/omp/transcripts/`.

`omp` does not natively execute `.claude/hooks.json`; its hook loader runs TypeScript extensions and tool-named shell hooks. On standalone-detached extraction workspaces that do not contain a `.claude/` directory, `omp` also discovers project rules, agents, slash commands, and skills from `.omp/`. The `deepextract-omp` wrapper and `omp/extensions/claude-hooks-bridge.ts` bridge close both gaps without modifying `hooks.json`, while Cursor and Claude Code continue reading `hooks.json` directly.

No IDE login or proprietary proxy is required. `omp` works directly with built-in providers such as OpenRouter (`OPENROUTER_API_KEY`) as well as custom OpenAI-compatible endpoints configured in `models.yml`.

---

## Workspace Layouts (`.claude/` Overlay, Source Checkout, and Standalone Detached)

### 1. Installed `.claude/` Overlay Layout

When DeepExtractRuntime is cloned as `.claude/` inside an extraction root:

```text
<output_root>/
  .claude/                               DeepExtractRuntime checkout
    bin/deepextract-omp                  Cross-platform launcher
    bin/deepextract-omp.cmd              Windows CMD launcher
    helpers/deepextract_omp.py           Wrapper planner and linker
    helpers/omp_claude_hooks_bridge.py   Python hooks.json bridge
    helpers/omp_grind_live_proof_pad.py  Scratchpad proof helper
    helpers/omp_rpc_client.py            JSON-RPC v2 client & host-tool server
    omp/extensions/claude-hooks-bridge.ts
    config/omp/models.yml.example
    config/omp/profiles/                 general.yml, vr-flow.yml, openrouter-ds41-flash.yml, openrouter-glm53-flash.yml
    hooks/scratchpads/                   Session grind-loop scratchpads
    hooks.json
    rules/  agents/  commands/  skills/
  .omp/                                  Created by deepextract-omp (gitignored)
    .deepextract_runtime.json            Runtime manifest (agent_dir, python, managed_links)
    extensions/claude-hooks-bridge.ts    Hardlink or copy of runtime extension
    rules/                               NTFS junction (Windows) or symlink -> .claude/rules
    agents/                              Linked agent prompts
    models.yml                           Optional local provider file
  work/
    .session_state/                      Bridge status ring and health JSON
    omp/transcripts/                     Session JSONL and launches.jsonl
    omp/agent/models.yml                 Managed link/copy when models.yml is active
```

### 2. Standalone Detached Extraction Layout

When DeepExtractRuntime lives in its own checkout (for example `C:\code\github\DeepExtractRuntime`) and `--project <extraction_dir>` points at a standalone extraction folder that has **no** `.claude/` directory:

- `discovery_link_plan(project, agent_dir)` links `rules`, `agents`, **`commands`**, and **`skills`** (each whenever `<project>/.claude/<kind>` is absent) plus `extensions/claude-hooks-bridge.ts` into `<project>/.omp/`.
- Standalone `omp` sessions therefore discover `/triage`, `/explain`, `/audit`, and all 17 `skills/*` identically to `.claude/` overlay workspaces without creating a rogue `.claude/` folder inside the extraction directory.
- `<project>/.omp/.deepextract_runtime.json` records `version`, `agent_dir`, `project_root`, `python` (`sys.executable`), and `managed_links` so the hardlinked/copied TypeScript extension and Python bridge always locate the external `agent_dir` and virtual-environment Python interpreter.

### Windows NTFS Junction and File-Link Safety

Unprivileged Windows accounts cannot create POSIX directory symlinks (`WinError 1314`). `deepextract_omp.py` handles Windows filesystem semantics deterministically:

- **Directory links (`rules`, `commands`, `skills`)**: Created as NTFS directory junctions (`mklink /J`) on Windows when `os.symlink` is unavailable. Existing junctions are detected with `dst.is_junction()` and removed cleanly via `os.rmdir(dst)` (never `Path.unlink()`, which raises `WinError 5` on NTFS junctions).
- **File links (`extensions/claude-hooks-bridge.ts`, `agents/*.md`, `work/omp/agent/models.yml`)**: Verify ownership against `managed_links` in `.omp/.deepextract_runtime.json` and **always call `dst.unlink()` before `os.link()` or `shutil.copy2()`** so refreshing a copied or hardlinked file never truncates the runtime source file in place.
- **Python interpreter resolution on Windows**: `claude-hooks-bridge.ts` checks `DEEPEXTRACT_PYTHON` / `PYTHON` -> `manifest.python` from `.omp/.deepextract_runtime.json` -> `["python", "python3"]` on `win32` (probed with `python -c "import sys; sys.exit(0)"`), avoiding the Microsoft Store `WindowsApps\python3.exe` stub.

> [!CAUTION]
> **Windows NTFS Junction Cleanup Warning:** Never run `Path.rglob("*")` delete loops or Windows PowerShell 5.1 `Remove-Item -Recurse` over `<project>/.omp/` junctions — both traverse NTFS directory junctions into the live runtime `rules/`, `agents/`, `commands/`, and `skills/` directories and delete their contents! Always remove `.omp/` junctions via `os.rmdir(junction_path)` or Python 3.10+ `shutil.rmtree()` (which unlinks NTFS junctions safely without recursing into their targets).

---

## Installation & Quick Start

Requirements: Python 3.10+, `omp` (`@oh-my-pi/pi-coding-agent`) on `PATH`, and `PyYAML` (`pyyaml>=6.0`, declared in `pyproject.toml`; only required when validating a custom `models.yml` file — built-in `omp` providers such as `openrouter/*` work even without `models.yml`).

From an installed `.claude/` overlay workspace:

```bash
# POSIX / Git Bash / macOS / Linux
python .claude/bin/deepextract-omp --help

# Windows PowerShell / CMD
.\.claude\bin\deepextract-omp.cmd --help
```

From a standalone runtime checkout targeting a detached extraction directory:

```powershell
$env:OPENROUTER_API_KEY = "<your-key>"
.\bin\deepextract-omp.cmd --project C:\extractions\my_target -- `
  --model openrouter/z-ai/glm-5.3-flash `
  -p "Run the DeepExtract /triage workflow for adhsvc.dll."
```

---

## Provider & Secret Configuration

### Built-In Providers (`openrouter/*`, `fireworks/*`, etc.)

`omp` includes native support for OpenRouter and other public providers. Export `OPENROUTER_API_KEY` (or place it in `.claude/config/secrets.env`, gitignored) and pass `--model openrouter/z-ai/glm-5.3-flash` or `--model openrouter/deepseek/deepseek-v4.1-flash`:

```bash
export OPENROUTER_API_KEY="sk-or-v1-..."
python .claude/bin/deepextract-omp --project "$OUTPUT_ROOT" -- \
  --model openrouter/deepseek/deepseek-v4.1-flash \
  --config .claude/config/omp/profiles/vr-flow.yml \
  -p "Run /triage adhsvc.dll"
```

The wrapper's gap-fill secret loader (`DEFAULT_SECRET_KEYS`) injects only allowlisted provider environment variables when unset in the parent environment:

- `OPENROUTER_API_KEY`
- `ANTHROPIC_API_KEY`
- `OPENAI_API_KEY`
- `GEMINI_API_KEY`
- `DEEPSEEK_API_KEY`
- `FIREWORKS_API_KEY`

### Optional Custom `models.yml` (`openrouter` + `local`)

To configure local OpenAI-compatible inference servers (vLLM, SGLang, llama.cpp, Ollama) or custom model metadata, copy `.claude/config/omp/models.yml.example` to `<project>/.omp/models.yml`:

```bash
cp .claude/config/omp/models.yml.example .omp/models.yml
```

| Provider ID | Endpoint | Credential |
| --- | --- | --- |
| `openrouter` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| `local` | `http://127.0.0.1:8000/v1` | `auth: none` |

When `--models-file` is passed or `<project>/.omp/models.yml` exists, the wrapper validates the YAML document fail-closed before launch, installs it to `<project>/work/omp/agent/models.yml`, and sets `PI_CODING_AGENT_DIR=<project>/work/omp/agent` for the child process (when unset):

- `apiKey` must be a plain environment-variable name (e.g., `OPENROUTER_API_KEY`) or `!` shell indirection.
- Literal API keys and `${NAME}` brace expressions are rejected with exit code `2` before `omp` starts.
- Explicit `--api-key` CLI arguments are redacted to `[REDACTED]` in dry-run output, `--prepare-only` JSON, and `launches.jsonl`.

Example with a local OpenAI-compatible server:

```bash
python .claude/bin/deepextract-omp --project "$OUTPUT_ROOT" -- \
  --model local/qwen-coder -p "ping"
```

---

## Wrapper CLI Reference

```text
python .claude/bin/deepextract-omp [wrapper flags] [--] [omp flags and prompt]
```

| Flag | Effect |
| --- | --- |
| `--project DIR` | Extraction root. Defaults to `cwd` when it contains `.claude/hooks.json` or extraction markers, else parent of `.claude/`. Filesystem root is rejected. |
| `--models-file PATH` | Custom provider YAML file (validated fail-closed before launch). |
| `--secrets-file PATH` | Optional `KEY=VALUE` file used to gap-fill `DEFAULT_SECRET_KEYS` (default: `<agent_dir>/config/secrets.env` when present). |
| `--no-secrets` | Disable reading `secrets.env`. |
| `--omp PATH` | Explicit `omp` executable path (default: `PATH` lookup via `shutil.which`). |
| `--thinking LEVEL` | Default thinking level when `omp` argv omits `--thinking` (default `high`, or `DEEPEXTRACT_OMP_THINKING`). |
| `--no-auto-approve` | Omit `--auto-approve` and `--approval-mode yolo`. |
| `--allow-ephemeral-session` | Allow forwarding `--no-session` (disables session JSONL persistence). |
| `--prepare-only` | Materialize `.omp/` links, `.omp/.deepextract_runtime.json`, transcript directory, and `models.yml` copy, print plan JSON, and exit without starting `omp`. |
| `--dry-run` | Compute and print launch plan JSON without writing to disk or spawning `omp`. |
| `-h`, `--help` | Show wrapper usage. |

Defaults added when absent from `omp` argv:

- `--cwd <project>`
- `--session-dir <project>/work/omp/transcripts` (unless `--allow-ephemeral-session` + `--no-session`)
- `--thinking high`
- `--print-thoughts` in print mode (`-p` / `--print`) unless `--hide-thinking` is set
- `--auto-approve --approval-mode yolo` (unless `--no-auto-approve`)

---

## Transcripts & Session State

All session transcripts are written under `<project>/work/omp/transcripts/`:

- **Per-session JSONL**: `message` turns (including `toolCall`, tool results, and `thinking` blocks), `thinking_level_change`, `model_change`, and `custom` entries (`session-stop-continuation` when the grind loop continues a turn).
- **`launches.jsonl`**: One redacted record per real wrapper launch (timestamp, `session_dir`, redacted `argv`, exit code).
- **Bridge telemetry**: `<project>/work/.session_state/omp_hooks_bridge_status.json` (32-event ring buffer) and `<project>/work/.session_state/omp_hooks_bridge_health.json`.

---

## Lifecycle Hooks Bridge & Grind Loop

`omp/extensions/claude-hooks-bridge.ts` reads `<project>/.omp/.deepextract_runtime.json` (or `.claude/hooks.json`) and invokes `helpers/omp_claude_hooks_bridge.py` to execute configured hooks from `hooks.json`:

| `omp` Extension Event | `hooks.json` Event | Public Runtime Hook Script |
| --- | --- | --- |
| `session_start` | `sessionStart` | `hooks/inject-module-context.py` |
| `tool_call` | `preToolUse` / `beforeShellExecution` | Optional custom tool guardrails |
| `tool_result` | `postToolUse` | Optional post-tool hooks |
| `session_stop` | `stop` | `hooks/grind-until-done.py` |
| `session_shutdown` | `sessionEnd` | `hooks/cleanup-workspace.py` |

- **Detached workspace awareness**: Hook stdin includes `cwd = <project>`, and all three runtime hooks call `resolve_hook_workspace_and_agent(stdin_data, _AGENT_DIR)` so module context injection, grind scratchpad checks, and workspace cleanup target the right extraction root and agent directory.
- **Session scratchpads**: Stored at `.claude/hooks/scratchpads/{session_id}.md` (resolved via `helpers.session_utils.scratchpad_path(session_id, agent_dir=layout.agent_dir)`).
- **Live grind proof helper**:
  ```bash
  python .claude/helpers/omp_grind_live_proof_pad.py --session-id "$AGENT_SESSION_ID"
  ```
  Writes a two-item unchecked scratchpad for deterministic verification of `session_stop` continuation (`continue: true`, `decision: "block"`).
- **In-session diagnostics**: Run `/deepextract-hooks-status` inside an interactive `omp` session to inspect bridge health.

---

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `deepextract-omp: refusing to use the filesystem root` | `--project` omitted and detected root resolved to `/` or drive root. | Pass `--project <extraction_dir>` explicitly. |
| Exit code `2`, `literal value` or brace reference error | `apiKey` in `models.yml` contains a literal secret or `${VAR}` syntax. | Set `apiKey: OPENROUTER_API_KEY` (plain env var name) and export the variable in your shell or `config/secrets.env`. |
| Exit code `127`, `omp binary not found` | `omp` is not on `PATH`. | Install `@oh-my-pi/pi-coding-agent` or pass `--omp <path-to-omp>`. |
| Standalone detached workspace missing `/triage` or skills | Raw `omp` was started without preparing `.omp/` discovery links. | Launch via `deepextract-omp` or run `python bin/deepextract-omp --prepare-only --project <extraction_dir>` first. |
| Hooks never fire in `--mode rpc` | Raw RPC sessions bypass wrapper preparation unless `.omp/` was initialized. | Run `deepextract-omp --prepare-only --project <extraction_dir>` once before starting `omp_rpc_client.py`. |
| `PyYAML` missing error when using `models.yml` | Bare Python environment lacks `pyyaml` while a custom `models.yml` is present. | Install `pip install pyyaml>=6.0`, or remove `.omp/models.yml` when using built-in `openrouter/*` models. |
| Hooks run twice | Explicit `--extension` / `-e` / `--hook` passed alongside `.omp/extensions/claude-hooks-bridge.ts`. | Let `deepextract-omp` manage autoloading; if another extension is passed, the wrapper automatically retires its autoload link. |

Related documentation: [omp_rpc_integration.md](omp_rpc_integration.md), [omp_host_tools.md](omp_host_tools.md), [omp_external_agent_runbook.md](omp_external_agent_runbook.md), [troubleshooting.md](troubleshooting.md), [../hooks/README.md](../hooks/README.md).
