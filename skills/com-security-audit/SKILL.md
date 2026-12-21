---
name: com-security-audit
description: >-
  AI-driven COM interface security audit that discovers COM server methods,
  groups them by server risk tier (privilege boundary + SDDL + elevation),
  builds per-group callgraphs with depth-4 security analysis, and launches
  joined foreground LLM agents with adversarial prompting to find elevation bypass,
  marshalling abuse, activation permission gaps, and cross-apartment attacks.
  Use when the user asks to audit COM methods, find COM privilege escalation,
  check COM impersonation, analyze DCOM permissions, audit what callers can do
  via COM activation, or wants a comprehensive security audit of COM interface
  implementations.
cacheable: false
depends_on:
  - decompiled-code-extractor
  - map-attack-surface
  - com-interface-analysis
  - callgraph-tracer
---

# COM Security Audit

## Purpose

Perform a **comprehensive security audit of COM interface implementations** in
Windows PE binaries using LLM-driven code analysis.  Unlike generic logic
scanners that work per-entry-point, this skill discovers ALL COM server methods
in a module, groups them by effective server risk tier (derived from privilege
boundary, SDDL launch/activation permissions, and auto-elevation posture), and
prepares per-group analysis context so joined foreground LLM agents can analyze related
methods together.

The key insight is that COM methods exposed by servers at the same risk tier
should be analyzed as a group -- the agent learns the "correct pattern" from
well-protected methods, then spots deviations in others.  Grouping by risk tier
(rather than per-interface) lets the agent detect cross-interface inconsistencies
where one interface on a server has impersonation guards but another does not.

This is NOT a pattern scanner.  All vulnerability detection decisions are made
by the LLM agent using adversarial prompting specialized for COM interface
exploitation: missing `CoImpersonateClient`, elevation moniker bypass, custom
marshaller type confusion, DCOM activation permission gaps, cross-apartment
proxy manipulation, and DLL search-order hijacking of in-process servers.

## When to Use

- Auditing all COM methods in a service for logical exploitation
- Finding what low-integrity or medium-integrity callers can achieve via COM activation
- Checking impersonation correctness across all COM interface methods
- Detecting missing access checks on specific vtable code paths
- Identifying elevation bypass via auto-elevation or moniker abuse
- Finding DLL hijacking vectors for in-process servers loaded by SYSTEM processes
- Detecting permissive DCOM launch/activation permissions on privileged servers
- Analyzing custom marshaller implementations for type confusion
- Comparing security patterns across interfaces on the same COM server

## When NOT to Use

- Memory corruption in COM handler code -- use **ai-memory-corruption-scanner**
- Generic logic bugs not specific to COM -- use **ai-logic-scanner**
- Taint analysis from COM parameters to sinks -- use **ai-taint-scanner**
- COM interface enumeration without code audit -- use **com-interface-analysis**
- Single-function security audit -- use **security-dossier** + `/audit`

## Data Sources

- **Analysis DB** (`extracted_dbs/<module>.db`): function data, xrefs, assembly
- **COM index** (via `com-interface-analysis`): CLSIDs, server identity, SDDL,
  elevation flags, activation contexts, interface method tables
- **Entry points** (via `map-attack-surface`): COM_VTABLE_METHOD classification
- **Callgraph** (via `callgraph-tracer`): cross-module call chains
- **Module profile** (`module_profile.json`): API profile, scale metrics
- **Function index** (`function_index.json`): library vs application filtering

## Utility Scripts

### `build_com_threat_model.py`

Build a COM-specific threat model with per-server risk tier analysis.

```bash
python .claude/skills/com-security-audit/scripts/build_com_threat_model.py \
    <db_path> --json
```

Produces: module identity, COM server metadata (CLSIDs, threading model,
server type, SDDL permissions, elevation flags), per-method security
annotations (impersonation pattern, access check presence, dangerous operations
reachable), method grouping by effective risk tier, crown-jewel operations
reachable from each group.

### `_security_analysis.py`

Shared security pattern analysis module used by both scripts above.  Provides
API sets (impersonation via `CoImpersonateClient`/`CoRevertToSelf`, access
checks, dangerous operations), shallow analysis from direct callees, and
**depth-4 deep analysis** via `chain_analysis.py` that scans the full forward
call tree for security patterns.

This is an internal module, not a standalone CLI script.

### `prepare_com_audit_context.py`

Group COM methods by server risk tier and build per-group callgraphs.

```bash
python .claude/skills/com-security-audit/scripts/prepare_com_audit_context.py \
    <db_path> [--depth N] [--with-code] [--json]
```

Produces: method groups by risk tier (`critical_elevation`, `high_system_oop`,
`medium_privileged`, `low_user_context`, `inproc_hosted`, `unknown`),
per-group callgraph JSON with traversal plans, preloaded code for depth 0+1
MUST_READ functions (with `--with-code`).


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

### Full COM Security Audit (via `/com-audit` command)

- [ ] Phase 0: Run `build_com_threat_model.py <db_path> --json`
- [ ] Phase 1: Run `prepare_com_audit_context.py <db_path> --depth 4 --with-code --json`
- [ ] Phase 2: Launch `security-auditor` subagent for per-group triage (likely/unlikely)
- [ ] Phase 3: Launch joined foreground `com-auditor` subagents (one per risk-tier group)
- [ ] Phase 4: Launch `security-auditor` subagent per finding for skeptic verification
- [ ] Phase 5: Write `.md` report + `.findings.json` companion
- [ ] Phase 6: Cross-report comparison with prior COM audits

### Subagent Enforcement

| Stage | Subagent Type | Purpose |
|-------|--------------|---------|
| 2 | `security-auditor` | Quick triage: likely/unlikely per group |
| 3 | `com-auditor` | Self-driving deep analysis per risk-tier group |
| 4 | `security-auditor` | Independent skeptic verification per finding |

Stage 3 launches ONE subagent per risk-tier group.  Groups are analyzed in joined foreground waves: launch multiple foreground subagents in one tool message, and do not advance until all return.  Each subagent is
self-driving: it reads deeper code itself via Shell.

## Integration with Other Skills

| Skill | Integration Point |
|-------|-------------------|
| `com-interface-analysis` | COM index data: CLSIDs, server types, SDDL, interfaces |
| `map-attack-surface` | Entry point discovery: COM_VTABLE_METHOD classification |
| `callgraph-tracer` | Per-group callgraph construction and traversal plans |
| `classify-functions` | Filter library boilerplate from application methods |
| `security-dossier` | Per-function security context (used for single-method deep dives) |
| `reconstruct-types` | COM interface vtable layout reconstruction |

## Direct Helper Module Access

Scripts in this skill import from `.claude/helpers/` for shared operations:

| Helper Module | Usage |
|---------------|-------|
| `com_index` | COM server lookup, CLSID resolution, interface enumeration |
| `sddl_parser` | Parse and evaluate SDDL permission strings |
| `cross_module_graph` | Cross-module callgraph traversal |
| `security_patterns` | API classification (dangerous ops, impersonation, access checks) |
| `callgraph_classify` | Node classification for traversal plan generation |
| `ipc_audit_common` | Shared IPC audit utilities (group building, context preparation) |

## Additional Resources

- `reference/com_vulnerability_patterns.md` -- COM-specific vulnerability patterns
- `reference/decompiler_pitfalls.md` -- IDA Hex-Rays decompiler misreadings
- `.claude/skills/com-interface-analysis/SKILL.md` -- COM index data access
- `.claude/docs/ai_scanner_authoring_guide.md` -- Full AI scanner pipeline docs

## Performance Expectations

| Module Scale | Expected Runtime | Parallelism |
|-------------|-----------------|-------------|
| Small (< 20 COM methods) | 5-15 min | 2-3 parallel groups |
| Medium (20-60 methods) | 15-40 min | 3-5 parallel groups |
| Large (60+ methods) | 40-90 min | 5-6 parallel groups |
