# dispatch-table-audit

Security audit of internal function-pointer dispatch tables in Windows PE binaries.

## Quick Start

```bash
# 1. Resolve the module's analysis DB
python .claude/skills/decompiled-code-extractor/scripts/find_module_db.py dns.exe --json

# 2. Build the dispatch threat model (Stage 0)
python .claude/skills/dispatch-table-audit/scripts/build_dispatch_threat_model.py \
    "extracted_dbs/dns_exe_ae0ddec06d.db" --json

# 3. Prepare callgraph context (Stage 1)
python .claude/skills/dispatch-table-audit/scripts/prepare_dispatch_audit_context.py \
    "extracted_dbs/dns_exe_ae0ddec06d.db" \
    --threat-model-path .claude/workspace/dispatch_threat_model/results.json \
    --depth 5 --with-code --json
```

## What It Does

1. Discovers function-pointer tables from IDA data xrefs (`.data`/`.rdata` segments)
2. Identifies dispatcher functions that index into each table
3. Traces reachability from external entry points to dispatchers
4. Detects co-indexed table sets (parallel arrays)
5. Builds per-table forward callgraphs with synthetic dispatch edges
6. Classifies nodes (MUST_READ / KNOWN_API / TELEMETRY / LIBRARY)
7. Preloads handler code for AI scanner consumption

## Output

Stage 0 produces: tables, reachability chains, co-indexed sets, dispatcher code.
Stage 1 produces: per-table callgraphs, traversal plans, coverage requirements.

Both outputs feed into AI scanner subagents (logic-scanner or memory-corruption-scanner)
for adversarial analysis of handler vulnerabilities.

## See Also

- `SKILL.md` for full documentation and workflow details
- `helpers/dispatch_table_discovery.py` for the discovery engine API
