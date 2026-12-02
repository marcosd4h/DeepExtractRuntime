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
