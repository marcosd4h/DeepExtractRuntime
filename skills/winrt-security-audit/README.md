# WinRT Security Audit

AI-driven WinRT interface security audit skill for the DeepExtractIDA Agent
Analysis Runtime.

## Quick Start

```bash
# Build WinRT-specific threat model
python .claude/skills/winrt-security-audit/scripts/build_winrt_threat_model.py \
    extracted_dbs/srvsvc_dll_7af81c0428.db --json

# Group methods by trust boundary and prepare per-group analysis context
python .claude/skills/winrt-security-audit/scripts/prepare_winrt_audit_context.py \
    extracted_dbs/srvsvc_dll_7af81c0428.db --depth 4 --with-code --json
```

## What It Does

1. Discovers all WinRT server methods via the WinRT index and entry point
   discovery
2. Analyzes each method's security posture (trust-level checks, capability
   enforcement, broker forwarding, dangerous operations reachable)
3. Groups methods by effective trust boundary level (trust level metadata +
   activation type + code-level security patterns)
4. Builds per-group callgraphs with traversal plans
5. Provides context for parallel LLM-driven security analysis

## Trust Boundary Levels

Methods are grouped by trust boundary level for cross-method comparison:

| Level | Description |
|-------|-------------|
| `base_trust_system` | Base-trust server running as SYSTEM, reachable by medium-IL callers |
| `base_trust_service` | Base-trust server running as a service, reachable by medium-IL callers |
| `partial_trust_privileged` | Partial-trust server with restricted capabilities |
| `full_trust_privileged` | Full-trust server running as SYSTEM or high risk tier |
| `in_process` | In-process server (loaded into caller's process) |
| `unknown` | Could not determine trust boundary from available metadata |

## Scripts

| Script | Purpose |
|--------|---------|
| `build_winrt_threat_model.py` | WinRT-specific threat model with trust-boundary analysis |
| `prepare_winrt_audit_context.py` | Group methods and build per-group callgraphs |

Internal modules (not standalone CLIs):

| Module | Purpose |
|--------|---------|
| `_security_analysis.py` | WinRT-specific security pattern detection and depth-4 analysis |
| `_common.py` | Workspace bootstrap, DB resolution, shared re-exports |

## WinRT-Specific API Sets

The `_security_analysis.py` module extends `helpers.security_patterns` with:

| API Set | Examples |
|---------|---------|
| Activation | `RoActivateInstance`, `RoGetActivationFactory` |
| Trust-level checks | `CheckTrustLevel`, `CoDecideActivationType` |
| Capability checks | `CheckTokenCapability`, `RtlCheckTokenCapability` |
| Broker forwarding | `RuntimeBroker_ForwardCall`, `SvcHost_BrokerForward` |

## Audit Pipeline (6 Phases)

| Phase | Description |
|-------|-------------|
| 0 | Build WinRT threat model (`build_winrt_threat_model.py`) |
| 1 | Prepare per-group callgraph context (`prepare_winrt_audit_context.py`) |
| 2 | Triage: `security-auditor` subagent classifies groups as likely/unlikely |
| 3 | Deep analysis: parallel `winrt-auditor` subagents (one per trust-boundary group) |
| 4 | Skeptic verification: `security-auditor` subagent per finding |
| 5 | Write `.md` report + `.findings.json` companion |
| 6 | Cross-report comparison with prior WinRT audit results |

## Reference Materials

| File | Purpose |
|------|---------|
| `reference/decompiler_pitfalls.md` | IDA Hex-Rays decompiler misreadings |
| `.claude/docs/ai_scanner_authoring_guide.md` | Full AI scanner pipeline documentation |

## Related

- **Command**: `/winrt-audit` -- full automated WinRT security audit pipeline
- **Agent**: `winrt-auditor` -- specialized LLM agent for WinRT exploitation analysis
- **Skill**: `winrt-interface-analysis` -- WinRT index data (activation classes,
  trust levels, interfaces)
- **Command**: `/winrt` -- WinRT enumeration and surface mapping (no code audit)
