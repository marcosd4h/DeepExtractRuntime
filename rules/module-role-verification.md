---
description: When a finding depends on a specific DLL loading at runtime, verify module role and reachability via PE import chains and decompiled code. Prevent reasoning bias that infers core-system status from module names or exports.
alwaysApply: false
paths:
  - ".claude/commands/hunt-execute.md"
  - ".claude/commands/hunt-plan.md"
  - ".claude/commands/memory-scan.md"
  - ".claude/commands/ai-logical-bug-scan.md"
  - ".claude/commands/taint.md"
  - ".claude/commands/dispatch-audit.md"
  - ".claude/commands/rpc-audit.md"
  - ".claude/commands/com-audit.md"
  - ".claude/commands/winrt-audit.md"
  - ".claude/commands/scan.md"
  - ".claude/commands/audit.md"
  - ".claude/commands/triage.md"
  - ".claude/commands/batch-audit.md"
  - ".claude/skills/map-attack-surface/SKILL.md"
  - ".claude/commands/full-report.md"
  - ".claude/commands/prioritize.md"
globs:
  - ".claude/commands/hunt-execute.md"
  - ".claude/commands/hunt-plan.md"
  - ".claude/commands/memory-scan.md"
  - ".claude/commands/ai-logical-bug-scan.md"
  - ".claude/commands/taint.md"
  - ".claude/commands/dispatch-audit.md"
  - ".claude/commands/rpc-audit.md"
  - ".claude/commands/com-audit.md"
  - ".claude/commands/winrt-audit.md"
  - ".claude/commands/scan.md"
  - ".claude/commands/audit.md"
  - ".claude/commands/triage.md"
  - ".claude/commands/batch-audit.md"
  - ".claude/skills/map-attack-surface/SKILL.md"
  - ".claude/commands/full-report.md"
  - ".claude/commands/prioritize.md"
---

# Module Role Verification Gate

When a security finding depends on a specific DLL being loaded at runtime,
**do NOT infer the module's role or reachability from its name, exports, or
file description alone.** Always verify through the following three checks.

## The Three Checks

### Check A -- PE Import-Chain Reachability

Trace whether the target module is reachable from the main executable(s)
via the Windows PE loader's static import table.

**How:** Use `helpers.import_export_index.ImportExportIndex` or the
`import-export-resolver` / `callgraph-tracer` skills:

```bash
python .claude/skills/callgraph-tracer/scripts/module_dependencies.py \
    --module <target.dll> --json
```

**Pass criterion:** At least one import chain from an `.exe` entry point
to the target module exists. This confirms the Windows loader will map
the module into the process address space under normal startup.

**Fail criterion:** Zero import-chain paths from any `.exe` to the target
module. The module is **orphaned** at the PE loader level and will not
load unless something explicitly calls `LoadLibrary*` (or COM/WinRT
activation) on it.

### Check B -- Dynamic Load References in Decompiled Code

If Check A fails, search the decompiled code and strings of root
executables and their direct import dependencies for explicit dynamic
load calls or COM/WinRT activation references to the target module.

**How:** Search across modules with `unified_search.py` or on a target DB
with `list_functions.py`:

```bash
python .claude/helpers/unified_search.py --all --query "<target_module_stem>" --json
python .claude/skills/decompiled-code-extractor/scripts/list_functions.py \
    <main_exe.db> --search "LoadLibrary" --json
```

**Pass criterion:** A function in the main executable (or a statically
loaded dependency) contains a `LoadLibrary*` / `GetModuleHandle*` call
referencing the target module name, or the module is registered as an
active COM/RPC/WinRT server reachable from the target host process.

**Fail criterion:** No static import chain, dynamic load reference, or
active IPC server registration references the target module. Combined
with Check A failure, the module is confirmed **orphaned**.

### Check C -- Metadata Indicators (Feature-Gate / Optional Plugin)

If a module does not load during standard operation, check its
`file_info.json` metadata (`extracted_code/<module>/file_info.json`) for
indicators that it requires non-default activation.

Strong indicators:

| Indicator | Example | Meaning |
|---|---|---|
| `file_description` contains "plugin", "extension", "helper", "tool", "AI", "ML", "assistant", "add-on" | `"Optional Extension Helper"` | Optional / non-core component |
| `base_dir` contains `plugins\`, `extensions\`, `extras\`, `optional\` | `plugins\aux_parser.dll` | Not in core install directory |
| Exports are auxiliary model/plugin hooks rather than core APIs | `_TextExtraction`, `_ToolRecommender` | Optional plugin, not core engine |
| `product_name` differs from main executable's product | Legacy SDK version vs main app | Legacy or auxiliary library |

## Verdict Matrix

| Check A (PE chain) | Check B (Dynamic load / IPC) | Check C (Feature-gate) | Verdict |
|---|---|---|---|
| PASS | N/A | N/A | **REACHABLE via standard startup** -- finding is potentially reachable |
| FAIL | PASS | N/A | **REACHABLE via dynamic load / IPC** -- reachable if attacker can trigger that load/activation path |
| FAIL | FAIL | STRONG | **NOT REACHABLE via standard attack vectors** -- requires non-default activation (feature flag, registry setting, explicit user action) |
| FAIL | FAIL | WEAK / NONE | **LIKELY ORPHANED** -- treat as non-reachable unless additional activation evidence is found |

## Common Reasoning Biases to Avoid

| Bias | Example | Why Wrong | Correct Approach |
|---|---|---|---|
| **Name implies role** | `FooCoreParser.dll` -> "must be the core parser" | Names and descriptions are marketing labels, not runtime guarantees | Run Check A; verify import-chain reachability |
| **Exports imply role** | Module exports parser entry points -> "must be active" | Exports exist on disk but may be dead code in the current build | Run Check A + Check B; verify the module is actually mapped |
| **Location implies role** | `System32\some.dll` -> "must be loaded by default" | System directories contain optional and legacy components too | Run Check C; check `file_info.json` and loader reachability |
| **Prior version assumption** | "In older versions this DLL was the core parser, so it still is" | Binaries evolve; legacy libraries are often retained as optional dependencies | Always verify against the **current build** being analyzed |

## Integration with Audit Workflows

When writing an audit report that depends on a specific DLL loading at
runtime:

1. **State the Check A result first** (PE import-chain reachability).
2. **If Check A fails, state Check B result** (dynamic load / IPC
   activation references).
3. **If both fail, state Check C indicators** (feature-gate metadata).
4. **Conclude with the verdict** from the matrix above.

Never omit import-chain analysis when a finding depends on a specific DLL.
The presence of vulnerable code on disk is **necessary but not sufficient**
for reachability.
