---
name: rpc-security-audit
description: >-
  AI-driven RPC interface security audit that discovers RPC handler methods,
  groups them by authentication/authorization level, builds per-group
  callgraphs, and launches joined foreground LLM agents with adversarial prompting to
  find logical exploitation opportunities. Use when the user asks to audit
  RPC methods, find RPC auth bypass, check RPC impersonation, analyze RPC
  security callbacks, audit what authenticated users can do via RPC, or wants
  a comprehensive security audit of RPC interface implementations.
cacheable: false
depends_on: ["decompiled-code-extractor", "map-attack-surface", "rpc-interface-analysis", "callgraph-tracer"]
---

# RPC Security Audit

## Purpose

Perform a **comprehensive security audit of RPC interface implementations** in
Windows PE binaries using LLM-driven code analysis.  Unlike generic logic
scanners that work per-entry-point, this skill discovers ALL RPC handler
methods in a module, groups them by effective authentication/authorization
level (detected from code patterns), and prepares per-group analysis context
so joined foreground LLM agents can analyze related methods together. These are joined foreground waves, not background tasks.

The key insight is that RPC methods sharing the same access control pattern
should be analyzed as a group -- the agent learns the "correct pattern" from
well-protected methods, then spots deviations in others.

This is NOT a pattern scanner.  All vulnerability detection decisions are made
by the LLM agent using adversarial prompting specialized for RPC interface
exploitation: missing impersonation, access check bypass, confused deputy,
NTLM coercion, and privilege leaks.

## When to Use

- Auditing all RPC methods in a service for logical exploitation
- Finding what any authenticated user can do via an RPC interface
- Checking impersonation correctness across all RPC handlers
- Detecting missing access checks on specific code paths
- Identifying confused deputy patterns in RPC services
- Finding NTLM coercion vectors via SYSTEM-level outbound connections
- Cross-referencing RPC implementation against protocol specifications
- Comparing access control patterns across methods in the same interface

## When NOT to Use

- Memory corruption in RPC handlers -- use **ai-memory-corruption-scanner**
- Generic logic bugs not specific to RPC -- use **ai-logic-scanner**
- Taint analysis from RPC parameters to sinks -- use **ai-taint-scanner**
- RPC interface enumeration without code audit -- use **rpc-interface-analysis**
- Single-function security audit -- use **security-dossier** + `/audit`

## Data Sources

- **Analysis DB** (`extracted_dbs/<module>.db`): function data, xrefs, assembly
- **RPC index** (via `rpc-interface-analysis`): interface UUIDs, opnums, stubs
- **Entry points** (via `map-attack-surface`): RPC_HANDLER classification
- **Callgraph** (via `callgraph-tracer`): cross-module call chains
- **Module profile** (`module_profile.json`): API profile, scale metrics
- **Function index** (`function_index.json`): library vs application filtering

## Utility Scripts

### `build_rpc_threat_model.py`

Build an RPC-specific threat model with method-level authentication analysis.

```bash
python .claude/skills/rpc-security-audit/scripts/build_rpc_threat_model.py \
    <db_path> --json
```

Produces: module identity, RPC interface metadata (UUID, transport, auth),
per-method security annotations (access check presence, impersonation pattern,
security callback enforcement), method grouping by effective auth level,
crown-jewel operations reachable from each group.

### `_security_analysis.py`

Shared security pattern analysis module used by both scripts above.  Provides
API sets (access check, impersonation, dangerous operations), shallow
analysis from direct callees, and **depth-4 deep analysis** via
`chain_analysis.py` that scans the full forward call tree for security
patterns.

This is an internal module, not a standalone CLI script.

### `_callback_decode.py`

Decode RPC security callback opnum-range access policies from decompiled code.
Pattern-matches on `RPC_CALL_ATTRIBUTES_V2_W` field checks and
subtraction/comparison sequences to extract per-opnum reachability
(`remote`, `local_only`, `cluster_or_local`).

This is an internal module, not a standalone CLI script.

### `prepare_rpc_audit_context.py`

Group RPC methods by authentication level and build per-group callgraphs.

```bash
python .claude/skills/rpc-security-audit/scripts/prepare_rpc_audit_context.py \
    <db_path> [--depth N] [--with-code] [--json]
```

Produces: method groups (`no_auth`, `no_auth_dangerous`, `any_authenticated`,
`access_check_only`, `admin`, `unknown`), per-group callgraph JSON with
traversal plans, preloaded code for depth 0+1 MUST_READ functions (with
`--with-code`).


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

### Full RPC Security Audit (via `/rpc-audit` command)

- [ ] Phase 0: Run `build_rpc_threat_model.py <db_path> --json`
- [ ] Phase 1: Run `prepare_rpc_audit_context.py <db_path> --depth 4 --with-code --json`
- [ ] Phase 2: Launch `security-auditor` subagent for per-group triage (likely/unlikely)
- [ ] Phase 3: Launch joined foreground `rpc-auditor` subagents (one per auth-level group)
- [ ] Phase 4: Launch `security-auditor` subagent per finding for skeptic verification
- [ ] Phase 5: Write `.md` report + `.findings.json` companion
- [ ] Phase 6: Cross-report comparison with prior RPC audits

### Subagent Enforcement

| Stage | Subagent Type | Purpose |
|-------|--------------|---------|
| 2 | `security-auditor` | Quick triage: likely/unlikely per group |
| 3 | `rpc-auditor` | Self-driving deep analysis per auth-level group |
| 4 | `security-auditor` | Independent skeptic verification per finding |

Stage 3 launches ONE subagent per auth-level group.  Groups are analyzed in joined foreground waves: launch multiple foreground subagents in one tool message, and do not advance until all return.  Each subagent is
self-driving: it reads deeper code itself via Shell.

## Performance

| Module Scale | Expected Runtime | Parallelism |
|-------------|-----------------|-------------|
| Small (< 20 RPC methods) | 5-15 min | 2-3 parallel groups |
| Medium (20-60 methods) | 15-40 min | 3-5 parallel groups |
| Large (60+ methods) | 40-90 min | 5-6 parallel groups |

## Additional Resources

- `reference/rpc_vulnerability_patterns.md` -- RPC-specific logic bug patterns
- `reference/decompiler_pitfalls.md` -- IDA Hex-Rays decompiler misreadings
- `.claude/skills/rpc-interface-analysis/SKILL.md` -- RPC index data access
- `.claude/docs/ai_scanner_authoring_guide.md` -- Full AI scanner pipeline docs
