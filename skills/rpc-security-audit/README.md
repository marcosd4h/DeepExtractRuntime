# RPC Security Audit

AI-driven RPC interface security audit skill for the DeepExtractIDA Agent
Analysis Runtime.

## Quick Start

```bash
# Build RPC-specific threat model
python .claude/skills/rpc-security-audit/scripts/build_rpc_threat_model.py \
    extracted_dbs/srvsvc_dll_7af81c0428.db --json

# Group methods and prepare per-group analysis context
python .claude/skills/rpc-security-audit/scripts/prepare_rpc_audit_context.py \
    extracted_dbs/srvsvc_dll_7af81c0428.db --depth 4 --with-code --json
```

## What It Does

1. Discovers all RPC handler methods via the RPC index and entry point discovery
2. Analyzes each method's access control pattern (SsCheckAccess, AccessCheck,
   RpcImpersonateClient, etc.)
3. Groups methods by effective authentication level
4. Builds per-group callgraphs with traversal plans
5. Provides context for parallel LLM-driven security analysis

## Scripts

| Script | Purpose |
|--------|---------|
| `build_rpc_threat_model.py` | RPC-specific threat model with auth-level analysis |
| `prepare_rpc_audit_context.py` | Group methods and build per-group callgraphs |

## Reference Materials

| File | Purpose |
|------|---------|
| `reference/rpc_vulnerability_patterns.md` | 10 RPC-specific vulnerability patterns |
| `reference/decompiler_pitfalls.md` | IDA Hex-Rays decompiler misreadings |

## Related

- **Command**: `/rpc-audit` -- full automated RPC security audit pipeline
- **Agent**: `rpc-auditor` -- specialized LLM agent for RPC exploitation analysis
- **Skill**: `rpc-interface-analysis` -- RPC index data (UUIDs, stubs, topology)
