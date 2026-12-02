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
