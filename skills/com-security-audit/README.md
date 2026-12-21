# COM Security Audit

AI-driven COM interface security audit skill for the DeepExtractIDA Agent
Analysis Runtime.

## Quick Start

```bash
# Build COM-specific threat model
python .claude/skills/com-security-audit/scripts/build_com_threat_model.py \
    extracted_dbs/srvsvc_dll_7af81c0428.db --json

# Group methods by risk tier and prepare per-group analysis context
python .claude/skills/com-security-audit/scripts/prepare_com_audit_context.py \
    extracted_dbs/srvsvc_dll_7af81c0428.db --depth 4 --with-code --json
```

## What It Does

1. Discovers all COM server methods via the COM index and entry point discovery
2. Analyzes each method's security posture (CoImpersonateClient, access checks,
   dangerous operations reachable, elevation flags)
3. Groups methods by effective server risk tier (privilege boundary + SDDL +
   auto-elevation)
4. Builds per-group callgraphs with traversal plans
5. Provides context for parallel LLM-driven security analysis

## Scripts

| Script | Purpose |
|--------|---------|
| `build_com_threat_model.py` | COM-specific threat model with risk-tier analysis |
| `prepare_com_audit_context.py` | Group methods and build per-group callgraphs |

Internal module (not a standalone CLI):

| Module | Purpose |
|--------|---------|
| `_security_analysis.py` | Shared security pattern detection and depth-4 analysis |

## Reference Materials

| File | Purpose |
|------|---------|
| `reference/com_vulnerability_patterns.md` | 10 COM-specific vulnerability patterns |
| `reference/decompiler_pitfalls.md` | IDA Hex-Rays decompiler misreadings |

## Related

- **Command**: `/com-audit` -- full automated COM security audit pipeline
- **Agent**: `com-auditor` -- specialized LLM agent for COM exploitation analysis
- **Skill**: `com-interface-analysis` -- COM index data (CLSIDs, SDDL, interfaces)
