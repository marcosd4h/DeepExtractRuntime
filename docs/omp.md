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
