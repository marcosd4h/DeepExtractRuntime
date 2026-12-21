---
name: dispatch-table-audit
description: "AI-driven security audit of internal dispatch table implementations: discovers function-pointer tables from IDA data xrefs, groups handler methods by table, and builds per-table callgraphs with synthetic dispatch edges for AI scanner consumption. Use when the user asks to audit dispatch tables, find handler vulnerabilities, check size/write mismatch, analyze function pointer table security, or wants a comprehensive security audit of internal dispatch table implementations."
cacheable: false
depends_on: ["decompiled-code-extractor", "map-attack-surface"]
---

# Dispatch Table Audit

## Purpose

Discover and audit **internal function-pointer dispatch tables** in Windows PE
binaries using LLM-driven code analysis.  The skill finds tables via IDA data
xrefs, identifies dispatcher functions that index into them, traces reachability
from external entry points, and builds per-table callgraphs with synthetic
dispatch edges so an AI scanner can reason about which code is reachable through
the dispatch mechanism.

All semantic interpretation (table purpose, attacker model, parallel-family
pairing, vulnerability class) is performed by the AI triage/scanner agents --
not by programmatic pattern matching.  The scripts produce raw structural data
and callgraph context only.

## When to Use

- Audit a module's internal dispatch tables for handler vulnerabilities
- Find size/count mismatch between table allocation and slot population
- Analyze function pointer tables for write-what-where or type confusion
- Build callgraphs rooted at dispatch table handlers for downstream scanners
- Discover co-indexed table sets (parallel arrays) for integrity analysis
- Trace whether dispatch table handlers are reachable from external entry points

## When NOT to Use

- COM vtable auditing -- use **com-security-audit** (COM methods are filtered
  out during dispatch table discovery)
- RPC handler auditing -- use **rpc-security-audit**
- WinRT method auditing -- use **winrt-security-audit**
- General memory corruption scanning -- use **ai-memory-corruption-scanner**
- Logic bug scanning -- use **ai-logic-scanner**
- Module-wide vulnerability sweep -- use `/scan`

## Data Sources

### SQLite Databases (primary)

Individual analysis DBs in `extracted_dbs/` provide:

- `functions.inbound_xrefs` -- Data/Offset xrefs from .data/.rdata segments
- `functions.decompiled_code` -- Dispatcher and handler code
- `functions.simple_outbound_xrefs` -- Forward call edges
- `function_xrefs` table -- Cross-reference lookup for dispatcher identification
- `file_info` -- Module identity and PE metadata

### Dispatch Table Discovery

Uses `helpers.dispatch_table_discovery.discover_dispatch_tables()` which:

1. Scans all function inbound_xrefs for Data/Offset references
2. Groups contiguous addresses into candidate tables
3. Filters false positives (COM vtables, WinRT, .rdata guard tables)
4. Identifies dispatcher functions via xref lookup
5. Detects co-indexed table sets (parallel arrays)

### Cross-Module Callgraph

Uses `CrossModuleGraph` from `helpers/cross_module_graph.py` for forward
callgraphs from handler functions.  IPC edges are NOT injected.

## Scripts

| Script | Stage | Purpose |
|--------|-------|---------|
| `build_dispatch_threat_model.py` | 0 | Discover tables, trace reachability, collect dispatcher code |
| `prepare_dispatch_audit_context.py` | 1 | Build per-table callgraphs with synthetic dispatch edges |

### `build_dispatch_threat_model.py` -- Dispatch Threat Model (Stage 0)

Discovers dispatch tables, traces external reachability for each table's
dispatcher, collects co-indexed sets, and extracts dispatcher decompiled code.

```bash
python .claude/skills/dispatch-table-audit/scripts/build_dispatch_threat_model.py <db_path> --json
python .claude/skills/dispatch-table-audit/scripts/build_dispatch_threat_model.py <db_path> --json \
    --workspace-dir <run_dir> --workspace-step dispatch_threat_model
```

Output: `{status, module, tables, reachability, co_indexed_sets, _summary}`

### `prepare_dispatch_audit_context.py` -- Callgraph Context (Stage 1)

Builds per-table forward callgraphs from handler functions, classifies nodes,
adds synthetic dispatch edges, and optionally preloads depth 0+1 code.

```bash
python .claude/skills/dispatch-table-audit/scripts/prepare_dispatch_audit_context.py <db_path> \
    --threat-model-path <path_to_threat_model_results.json> --depth 5 --with-code --json
python .claude/skills/dispatch-table-audit/scripts/prepare_dispatch_audit_context.py <db_path> \
    --threat-model-path <path> --json \
    --workspace-dir <run_dir> --workspace-step dispatch_context
```

Output: `{status, module, tables, callgraph, traversal_plan, coverage_requirements, stats, _summary}`


## Required Agent Execution Semantics

Cursor subagents can run in foreground or background. Any triage, scanner,
auditor, developer, validator, or skeptic subagent whose output gates a later
phase, report, verdict, comparison, validation record, or scratchpad `DONE`
status is a required agent and MUST be foreground. When this skill says to run
agents in parallel, it means: launch multiple foreground subagents in one tool
message; do not advance until all return. For large batches, use bounded
foreground waves with explicit scratchpad checkpoints and expected workspace
result paths. Run the workspace barrier before downstream phases.

## Workflows

### Workflow 1: "Audit dispatch tables" (`/dispatch-audit`)

- [ ] Phase 0: Build dispatch threat model (`build_dispatch_threat_model.py`)
- [ ] Phase 1: Prepare callgraph context (`prepare_dispatch_audit_context.py --with-code`)
- [ ] Phase 2: Quick triage -- LLM assesses likely/unlikely per table based on
      structural signals (reachability, slot count, co-indexed sets, dispatcher
      complexity)
- [ ] Phase 3: Self-driving deep analysis -- launch scanner subagent(s) per
      table group with depth 0+1 code, callgraph, threat model, and DB path
- [ ] Phase 4: Skeptic verification -- independent LLM verifies each finding
- [ ] Phase 5: Report -- merge verified findings with coverage report

### Workflow 2: "Analyze a specific dispatch table"

- [ ] Phase 0: Build threat model (same script, full discovery)
- [ ] Phase 1: Prepare context with `--tables <table_id>` filter
- [ ] Phase 2-5: Same as Workflow 1 but scoped to one table

### Subagent Enforcement

Phases 2-4 MUST execute in subagents launched via the Task tool:

- Phase 2: `Task(subagent_type="security-auditor")` for triage
- Phase 3: `Task(subagent_type="logic-scanner")` for deep analysis
- Phase 4: `Task(subagent_type="security-auditor")` per finding for skeptic

## Integration with Other Skills

| Task | Recommended Skill |
|------|-------------------|
| Discover entry points for reachability | map-attack-surface |
| Trace call chains from dispatchers | callgraph-tracer |
| Reconstruct struct layouts around tables | reconstruct-types |
| Memory corruption in handler functions | ai-memory-corruption-scanner |
| Logic bugs in handler functions | ai-logic-scanner |
| Module-wide report with dispatch tables | generate-re-report |

## Vulnerability Classes (AI-Assessed)

The AI scanner evaluates dispatch table handlers for:

- **Index out-of-bounds**: Dispatcher uses unchecked index into table
- **Null slot invocation**: Dispatcher calls through unpopulated slot
- **Write-what-where**: Table in .data segment allows runtime overwrite
- **Type confusion**: Co-indexed tables with mismatched slot semantics
- **Handler argument mismatch**: Slots have inconsistent signatures
- **Missing bounds check**: Table size constant disagrees with actual slots
- **Race condition**: Table populated after dispatcher registration

## Performance

| Operation | Typical Time | Notes |
|-----------|-------------|-------|
| Dispatch table discovery | ~5-15s | Full inbound_xrefs scan |
| Reachability tracing | ~3-10s | Per-table from entry points |
| Callgraph preparation (depth 5) | ~30-60s | Per-table forward BFS |
| Code preload (depth 0+1) | ~5-15s | Batch DB extraction |
