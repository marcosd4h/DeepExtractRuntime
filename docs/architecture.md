# Architecture

The DeepExtractIDA Agent Analysis Runtime is installed as `.claude/` inside a
`DeepExtractIDA_output_root`. DeepExtractIDA produces the extractor outputs at
workspace root; this runtime adds commands, agents, hooks, rules, cache, and
workspace orchestration on top of those artifacts.

---

## Installed Workspace Model

The runtime is designed around a two-layer workspace:

1. **Extractor-managed root artifacts** produced by DeepExtractIDA
2. **Runtime-managed overlay** installed at `.claude/`

```text
<DeepExtractIDA_output_root>/
  AGENTS.md
  CLAUDE.md
  extraction_report.json
  logs/
  idb_cache/                    Optional extractor cache
  extracted_code/
    <module>/
      *.cpp / *.asm
      file_info.json
      function_index.json
      module_profile.json
  extracted_dbs/
    analyzed_files.db           Extractor-default 13-column tracking DB
    <module>_<hash>.db          Schema v1–v4 read-only analysis DB
  .claude/
    bin/                        deepextract-omp & deepextract-omp.cmd
    commands/
    agents/
    skills/
    helpers/
    hooks/
    omp/                        oh-my-pi TypeScript hooks bridge
    rules/                      Canonical Markdown rules (*.md)
    config/
    cache/
    workspace/
    tests/
    docs/
  .cursor/
    hooks.json
    rules/                      Mirrored Cursor rule twins (*.mdc)
  hooks.json
```

The tracking DB normally lives at `extracted_dbs/analyzed_files.db`. The helper
layer also supports a root-level `analyzed_files.db` fallback for compatibility
with older or single-file layouts, as well as **standalone detached extraction
roots** (via `--workspace-root <dir>`, hook `stdin["cwd"]` resolution in
`resolve_hook_workspace_and_agent()`, and `deepextract-omp --project <dir>`
writing `<dir>/.omp/.deepextract_runtime.json`).

---

## Layered Architecture

The runtime is organized into five layers. Each layer depends only on the
layers below it.

```mermaid
flowchart TD
    subgraph userFacing [UserFacing]
        Commands["Commands"]
    end

    subgraph orchestration [Orchestration]
        Agents["Agents"]
    end

    subgraph analysis [Analysis]
        Skills["Skills"]
    end

    subgraph infrastructure [Infrastructure]
        Helpers["Helpers Library"]
        Hooks["Hooks + Rules"]
    end

    subgraph data [Data]
        AnalysisDBs["Analysis DBs"]
        JSONMeta["JSON Metadata"]
        ExtractedCode["Extracted C++"]
        ExtractorReports["Extractor Reports + Logs"]
    end

    Commands --> Agents
    Commands --> Skills
    Agents --> Skills
    Skills --> Helpers
    Hooks --> Helpers
    Helpers --> AnalysisDBs
    Helpers --> JSONMeta
    Helpers --> ExtractedCode
    Helpers --> ExtractorReports
```

### Commands

Commands are user-facing Markdown workflows loaded from `.claude/commands/`.
The live registry (`commands/registry.json`) defines the current set.

### Agents

Agents are specialized subagents loaded from `.claude/agents/`. The live
registry currently defines **8 agents**:

- `re-analyst` -- explain and analyze decompiled functions
- `triage-coordinator` -- orchestrate multi-skill module analysis
- `security-auditor` -- vulnerability scanning, exploitability, finding verification
- `code-lifter` -- lift function groups with shared struct context
- `type-reconstructor` -- reconstruct C/C++ structs from memory patterns
- `memory-corruption-scanner` -- AI-driven memory corruption detection (LLM-only)
- `logic-scanner` -- AI-driven logic vulnerability detection (LLM-only)
- `taint-scanner` -- AI-driven taint analysis with trust boundary tracking (LLM-only)

### Skills

Skills are reusable analysis pipelines under `.claude/skills/`. The live
registry (`skills/registry.json`) defines all skills, ranging from extraction
helpers and call graph analysis to reconstruction, scanning, exploitability
assessment, and methodology-only guidance.

### Helpers

Helpers are the shared Python API under `.claude/helpers/`. They own DB access,
function resolution, config, cache, JSON output, progress reporting, workspace
handoff, and batch pipeline support.

### Hooks And Rules

Hooks live at `.claude/hooks/` and are activated from root-level `hooks.json`.
Rules live at `.claude/rules/` and define the behavioral conventions that keep
commands, agents, and skills consistent.

---

## Data Layer

The runtime treats all extractor outputs as **read-only**.

### Analysis Databases

Each `extracted_dbs/<module>_<hash>.db` (Schema versions `1` through **`4`**)
contains `file_info` (including Schema v4 `pe_image_base`, `ida_image_base`,
`pe_header_blob`, `data_directories`, and `tls_directory`), `functions`
(decompiled C++, EA-prefixed assembly, `0..100`-confidence xrefs, `rtti_vtable`
contexts, `stack_frame` v2 `has_gs_cookie`, and `loop_analysis` `switches`),
`function_xrefs`, `imports` (`UNIQUE(module_name, mangled_name, iat_ea)`),
`globals`, and `segments` (`zlib`-compressed segment blobs). Helper-mediated
access opens SQLite URIs with `?mode=ro`, enforces `PRAGMA query_only = ON`,
and converts signed two's-complement SQLite 64-bit addresses to unsigned 64-bit
EAs (`to_unsigned_ea`).

The tracking DB, usually `extracted_dbs/analyzed_files.db` (13 columns including
`run_id` and `failed_attempts`), maps module names and hashes to concrete
analysis DB paths.

### JSON Metadata

Each `extracted_code/<module>/` directory contributes:

- `function_index.json` for fast function-to-file resolution (`address`, `files`, `asm_files`, `library`, `is_flirt_lib` / `FLIRT_LIB`)
- `file_info.json` for binary metadata, PE directories, TLS, and function summaries
- `module_profile.json` for precomputed fingerprints (scale, `flirt_lib_count`/`flirt_lib_ratio`, complexity, `gs_cookie_coverage_pct`)

### Extracted Code

Grouped `.cpp` files under `extracted_code/<module>/` are the human-readable
view of the decompiled codebase. Reports generated by runtime commands are also
saved back into module-specific `reports/` directories under `extracted_code/`.

### Extractor Provenance

The output root may also contain:

- `extraction_report.json` for batch extraction provenance and status
- `logs/` for extractor and symbol resolution logs
- `idb_cache/` for optional cached IDA databases

---

## Execution Model

### Request Flow

```mermaid
sequenceDiagram
    participant User
    participant Agent
    participant Command as CommandDefinition
    participant Subagent
    participant Skill as SkillScript
    participant Helpers
    participant DB as AnalysisDB

    User->>Agent: /command module function
    Agent->>Command: Read .claude/commands/<command>.md
    Command-->>Agent: Step instructions
    Agent->>Subagent: Delegate context-heavy task (optional)
    Agent->>Skill: Run skill script(s)
    Skill->>Helpers: Resolve DBs, functions, cache, config
    Helpers->>DB: Read-only queries
    DB-->>Helpers: Structured records
    Helpers-->>Skill: Structured data
    Skill-->>Agent: JSON or workspace summary
    Agent-->>User: Synthesized report
```

Not every request uses every layer. Lightweight commands may call helpers or a
single skill directly; deeper workflows often use both subagents and multiple
skills.

### Workspace Handoff

Multi-step workflows write intermediate outputs under `.claude/workspace/`:

```text
.claude/workspace/<module>_<goal>_<timestamp>/
  manifest.json
  <step_name>/
    results.json
    summary.json
```

This keeps large payloads out of the agent context while preserving detailed
artifacts on disk. `helpers.workspace.py` is the source of truth for run
directory creation and manifest/result I/O.

### Grind Loop

Long-running iterative workflows use session-scoped scratchpads under
`.claude/hooks/scratchpads/{session_id}.md`:

1. A command or agent creates checklist items.
2. The agent checks items off as work completes.
3. The `stop` hook reads the scratchpad when the turn ends.
4. If unchecked items remain, the hook emits a follow-up message.
5. The host re-invokes the agent, bounded by `loop_limit` in `hooks.json`.

### Headless Pipeline Mode

`helpers/pipeline_cli.py` reuses the same runtime layers for batch execution.
The `/pipeline` slash command provides interactive access to the same CLI:

- `helpers.pipeline_schema` parses YAML and validates step names
- `helpers.pipeline_executor` coordinates module iteration and dispatch
- `triage-coordinator/analyze_module.py` backs `triage`, `security`,
  `full-analysis`, and `types`
- `security-auditor/run_security_scan.py` backs the full `scan` step
- direct skill-group steps still write to `.claude/workspace/`

The `workspace/...` output shorthand in pipeline YAML is normalized into
`.claude/workspace/...` by `helpers.pipeline_schema.render_output_path()`.

### Oh My Pi (`omp`) & JSON-RPC Host Tool Mode

`bin/deepextract-omp` (`bin/deepextract-omp.cmd` on Windows, backed by
`helpers/deepextract_omp.py`) links runtime discovery directories into
`<project>/.omp/`, writes `<project>/.omp/.deepextract_runtime.json`, and
installs `omp/extensions/claude-hooks-bridge.ts` (`helpers/omp_claude_hooks_bridge.py`)
so `omp` executes the configured `hooks.json` lifecycle hooks cleanly. For
headless automation, `helpers/omp_rpc_client.py` speaks JSON-RPC v2 (`--mode rpc`)
and serves 13 read-only DeepExtract query tools (`--host-tools`, `--workspace-root`)
over `host_tool_call`.

---

## Lifecycle Hooks

Installed workspaces configure **3** hook events in root-level `hooks.json`.

> Hook commands run relative to the output root, not relative to `.claude/`.

| Event | Script | Timeout | Purpose |
| ----- | ------ | ------- | ------- |
| `sessionStart` | `.claude/hooks/inject-module-context.py` | 15s | Inject module, registry, cache, and README overview context |
| `stop` | `.claude/hooks/grind-until-done.py` | 5s | Continue iterative work while scratchpad items remain |
| `sessionEnd` | `.claude/hooks/cleanup-workspace.py` | 10s | Remove stale run artifacts, state files, and cache |

### sessionStart

The session-start hook scans the output root and runtime overlay:

- `extracted_code/*/file_info.json`
- `extracted_code/*/module_profile.json`
- `extracted_dbs/*.db`
- `.claude/skills/*/SKILL.md`
- `.claude/rules/*.md` (and `.cursor/rules/*.mdc` twins when present)
- `skills/registry.json`, `agents/registry.json`, `commands/registry.json`
- README overviews for skills, commands, and agents at `full` context level

It also resolves a session ID and ensures
`.claude/hooks/scratchpads/` exists.

### stop

The stop hook reads the session scratchpad, parses checkbox state, and either:

- emits `{}` when everything is done, or
- emits `{ "followup_message": "..." }` when work remains

It also prunes stale scratchpads.

### sessionEnd

The session-end hook delegates to `helpers.cleanup_workspace.cleanup_workspace()`
to clean:

- stale `.claude/workspace/` runs
- stale agent state files
- stale cache entries

---

## Rules

The runtime ships the following canonical Markdown rules in `.claude/rules/`
(with synchronized `.cursor/rules/*.mdc` twins for Cursor):

| Rule | Purpose |
| ---- | ------- |
| [`workspace-pattern.md`](../rules/workspace-pattern.md) | Multi-step filesystem handoff contract |
| [`workspace-layout.md`](../rules/workspace-layout.md) | Installed output-root, detached workspace, and `.claude/` path conventions |
| [`grind-loop-protocol.md`](../rules/grind-loop-protocol.md) | Scratchpad structure and iteration behavior |
| [`error-handling-convention.md`](../rules/error-handling-convention.md) | Entry-point vs library error model |
| [`json-output-convention.md`](../rules/json-output-convention.md) | stdout/stderr and JSON wrapping conventions |
| [`missing-dependency-handling.md`](../rules/missing-dependency-handling.md) | Graceful degradation behavior |
| [`script-invocation-guide.md`](../rules/script-invocation-guide.md) | Script CLI signatures, DB path resolution, common mistakes |
| [`call-discovery-convention.md`](../rules/call-discovery-convention.md) | Xref-first call discovery, forbidden regex-only patterns |
| [`ai-scanner-orchestration.md`](../rules/ai-scanner-orchestration.md) | Self-driving AI scanner phases, escalation, skeptic verification |
| [`agent-tool-guardrails.md`](../rules/agent-tool-guardrails.md) | Shell pre-flight checklist, data access decision tree, path quoting |
| [`cache-conventions.md`](../rules/cache-conventions.md) | Cache location, TTL, DB-mtime invalidation, `--no-cache` bypass |

---

## Registries And Discoverability

Each runtime directory maintains two indexes:

- `registry.json` for machine-readable contracts
- `README.md` for human-readable guidance

The session-start hook reads the command, agent, and skill registries together
to build the initial routing context for every conversation.

---

## Testing

Installed-workspace command:

```bash
cd <DeepExtractIDA_output_root>/.claude && python -m pytest tests/ -v
```

The suite validates registry consistency, helper behavior, hook behavior,
workspace handoff, and integration across the layered architecture.

---

## Further Reading

| Topic | Document |
| ----- | -------- |
| End-to-end request flow | [integration_guide.md](integration_guide.md) |
| Headless batch pipelines | [pipeline_guide.md](pipeline_guide.md) |
| Writing commands | [command_authoring_guide.md](command_authoring_guide.md) |
| Writing agents | [agent_authoring_guide.md](agent_authoring_guide.md) |
| Writing skills | [skill_authoring_guide.md](skill_authoring_guide.md) |
| Helper APIs | [helper_api_reference.md](helper_api_reference.md) |
| Extractor data formats | [data_format_reference.md](data_format_reference.md) |
| Oh My Pi (`omp`) wrapper & hooks bridge | [omp.md](omp.md) |
| OMP JSON-RPC v2 integration | [omp_rpc_integration.md](omp_rpc_integration.md) |
| OMP read-only host tools | [omp_host_tools.md](omp_host_tools.md) |
