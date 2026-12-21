---
name: winrt-security-audit
description: >-
  AI-driven WinRT interface security audit that discovers WinRT server methods,
  groups them by trust boundary level (trust level + activation type +
  capability enforcement), builds per-group callgraphs with depth-4 security
  analysis, and launches joined foreground LLM agents with adversarial prompting to find
  trust-level bypass, capability bypass, broker escape, and activation filter
  gaps.  Use when the user asks to audit WinRT methods, find WinRT trust-level
  bypass, check capability enforcement, analyze broker forwarding, audit what
  callers can do via WinRT activation, or wants a comprehensive security audit
  of WinRT server implementations.
cacheable: false
depends_on:
  - decompiled-code-extractor
  - map-attack-surface
  - winrt-interface-analysis
  - callgraph-tracer
---

# WinRT Security Audit

## Purpose

Perform a **comprehensive security audit of WinRT server implementations** in
Windows PE binaries using LLM-driven code analysis.  Unlike generic logic
scanners that work per-entry-point, this skill discovers ALL WinRT server
methods in a module, groups them by effective trust boundary level (derived from
trust level metadata, activation type, capability requirements, and code-level
security patterns), and prepares per-group analysis context so parallel LLM
agents can analyze related methods together. These are joined foreground waves, not background tasks.

The key insight is that WinRT methods exposed by servers at the same trust
boundary should be analyzed as a group -- the agent learns the "correct pattern"
from well-protected methods, then spots deviations in others.  Grouping by
trust boundary level (rather than per-class) lets the agent detect cross-class
inconsistencies where one activation class on a server has capability guards but
another does not.

This is NOT a pattern scanner.  All vulnerability detection decisions are made
by the LLM agent using adversarial prompting specialized for WinRT interface
exploitation: missing trust-level validation, capability check bypass,
RuntimeBroker escape via forwarded calls, activation filter gaps allowing
partial-trust callers to reach full-trust code, and in-process server DLL
hijacking.

## When to Use

- Auditing all WinRT methods in a service for logical exploitation
- Finding what partial-trust or base-trust callers can achieve via WinRT activation
- Checking trust-level enforcement across all WinRT server methods
- Detecting missing capability checks on specific activation code paths
- Identifying broker escape via forwarded call manipulation
- Finding activation filter gaps that let lower-trust callers reach privileged methods
- Detecting in-process server DLL hijacking loaded by SYSTEM brokers
- Analyzing cross-class security pattern inconsistencies on the same WinRT server
- Comparing security patterns across interfaces on the same activation server

## When NOT to Use

- Memory corruption in WinRT handler code -- use **ai-memory-corruption-scanner**
- Generic logic bugs not specific to WinRT -- use **ai-logic-scanner**
- Taint analysis from WinRT parameters to sinks -- use **ai-taint-scanner**
- WinRT interface enumeration without code audit -- use **winrt-interface-analysis**
- Single-function security audit -- use **security-dossier** + `/audit`

## Data Sources

- **Analysis DB** (`extracted_dbs/<module>.db`): function data, xrefs, assembly
- **WinRT index** (via `winrt-interface-analysis`): activation classes, server
  identity, trust levels, capability requirements, activation types, access
  contexts, interface method tables
- **Entry points** (via `map-attack-surface`): WINRT_METHOD classification
- **Callgraph** (via `callgraph-tracer`): cross-module call chains
- **Module profile** (`module_profile.json`): API profile, scale metrics
- **Function index** (`function_index.json`): library vs application filtering

## Utility Scripts

### `build_winrt_threat_model.py`

Build a WinRT-specific threat model with per-server trust boundary analysis.

```bash
python .claude/skills/winrt-security-audit/scripts/build_winrt_threat_model.py \
    <db_path> --json
```

Produces: module identity, WinRT server metadata (activation classes, trust
levels, activation types, capability requirements, access contexts), per-method
security annotations (trust-level checks, capability checks, broker forwarding,
dangerous operations reachable), method grouping by effective trust boundary
level, crown-jewel operations reachable from each group.

### `_security_analysis.py`

Shared security pattern analysis module used by both scripts above.  Provides
WinRT-specific API sets (activation via `RoActivateInstance`/
`RoGetActivationFactory`, trust-level checks via `CheckTrustLevel`/
`CoDecideActivationType`, capability checks via `CheckTokenCapability`/
`RtlCheckTokenCapability`, broker forwarding), shallow analysis from direct
callees, and **depth-4 deep analysis** via `chain_analysis.py` that scans the
full forward call tree for security patterns.

This is an internal module, not a standalone CLI script.

### `prepare_winrt_audit_context.py`

Group WinRT methods by trust boundary level and build per-group callgraphs.

```bash
python .claude/skills/winrt-security-audit/scripts/prepare_winrt_audit_context.py \
    <db_path> [--depth N] [--with-code] [--json]
```

Produces: method groups by trust boundary level (`base_trust_system`,
`base_trust_service`, `partial_trust_privileged`, `full_trust_privileged`,
`in_process`, `unknown`), per-group callgraph JSON with traversal plans,
preloaded code for depth 0+1 MUST_READ functions (with `--with-code`).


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

### Full WinRT Security Audit (via `/winrt-audit` command)

- [ ] Phase 0: Run `build_winrt_threat_model.py <db_path> --json`
- [ ] Phase 1: Run `prepare_winrt_audit_context.py <db_path> --depth 4 --with-code --json`
- [ ] Phase 2: Launch `security-auditor` subagent for per-group triage (likely/unlikely)
- [ ] Phase 3: Launch joined foreground `winrt-auditor` subagents (one per trust-boundary group)
- [ ] Phase 4: Launch `security-auditor` subagent per finding for skeptic verification
- [ ] Phase 5: Write `.md` report + `.findings.json` companion
- [ ] Phase 6: Cross-report comparison with prior WinRT audits

### Subagent Enforcement

| Stage | Subagent Type | Purpose |
|-------|--------------|---------|
| 2 | `security-auditor` | Quick triage: likely/unlikely per group |
| 3 | `winrt-auditor` | Self-driving deep analysis per trust-boundary group |
| 4 | `security-auditor` | Independent skeptic verification per finding |

Stage 3 launches ONE subagent per trust-boundary group.  Groups are analyzed in joined foreground waves: launch multiple foreground subagents in one tool message, and do not advance until all return.  Each subagent is
self-driving: it reads deeper code itself via Shell.

## Integration with Other Skills

| Skill | Integration Point |
|-------|-------------------|
| `winrt-interface-analysis` | WinRT index data: activation classes, trust levels, activation types, interfaces |
| `map-attack-surface` | Entry point discovery: WINRT_METHOD classification |
| `callgraph-tracer` | Per-group callgraph construction and traversal plans |
| `classify-functions` | Filter library boilerplate from application methods |
| `security-dossier` | Per-function security context (used for single-method deep dives) |
| `reconstruct-types` | WinRT interface vtable layout reconstruction |

## Direct Helper Module Access

Scripts in this skill import from `.claude/helpers/` for shared operations:

| Helper Module | Usage |
|---------------|-------|
| `winrt_index` | WinRT server lookup, activation class resolution, interface enumeration |
| `cross_module_graph` | Cross-module callgraph traversal |
| `security_patterns` | API classification (dangerous ops, impersonation, access checks) |
| `callgraph_classify` | Node classification for traversal plan generation |
| `ipc_audit_common` | Shared IPC audit utilities (group building, context preparation) |

## Additional Resources

- `reference/winrt_vulnerability_patterns.md` -- WinRT-specific vulnerability patterns
- `reference/decompiler_pitfalls.md` -- IDA Hex-Rays decompiler misreadings
- `.claude/skills/winrt-interface-analysis/SKILL.md` -- WinRT index data access
- `.claude/docs/ai_scanner_authoring_guide.md` -- Full AI scanner pipeline docs

## Performance Expectations

| Module Scale | Expected Runtime | Parallelism |
|-------------|-----------------|-------------|
| Small (< 20 WinRT methods) | 5-15 min | 2-3 parallel groups |
| Medium (20-60 methods) | 15-40 min | 3-5 parallel groups |
| Large (60+ methods) | 40-90 min | 5-6 parallel groups |
