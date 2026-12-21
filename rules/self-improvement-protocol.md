---
description: Protocol for identifying and proposing runtime improvements during analysis sessions. Enforces that every improvement is portable across future workspaces, not tied to the current binary set.
alwaysApply: false
paths:
  - ".claude/rules/**"
  - ".claude/helpers/**"
  - ".claude/skills/**"
  - ".claude/agents/**"
  - ".claude/commands/**"
globs:
  - ".claude/rules/**"
  - ".claude/helpers/**"
  - ".claude/skills/**"
  - ".claude/agents/**"
  - ".claude/commands/**"
---

# Self-Improvement Protocol

## When This Applies

This rule governs proposing and implementing runtime improvements (new
helpers, skill upgrades, agent refinements, command updates, or rule
additions) discovered during analysis sessions. It defines mandatory quality
gates ensuring every improvement benefits **future workspaces**, not just the
current binary set.

## Portability Requirement

The DeepExtract runtime is deployed across diverse binary extraction
workspaces -- kernel drivers, user-mode services, COM servers, RPC endpoints,
WinRT components, sandboxed apps, and standalone binaries. Every improvement
MUST work when the runtime is installed on a workspace the author has never
seen.

Before proposing any improvement, answer:

1. **Would this help on a completely different binary?** (e.g., a kernel
   driver instead of a user-mode DLL, an x86 binary instead of x64)
2. **Does this assume specific modules, functions, or APIs exist?** If yes,
   it is too narrow.
3. **Does this assume a specific IPC type (RPC/COM/WinRT)?** If yes, either
   generalize across IPC types or scope it cleanly with a condition ("when
   the module exposes RPC interfaces...").

## Generalization Gate (Two Tests)

Every proposed improvement MUST pass BOTH tests. The full mechanism
constraints, quality bar, and scoring rubric applied to every runtime fix
live in `implementation-protocol.md`.

### Test 1: Substitution Test

1. Take the session-specific details (module, function, error, vuln type)
2. Replace them with completely different values from a different domain
3. If the improvement still helps -> pass
4. If the improvement becomes useless -> REJECT and rewrite

### Test 2: Workspace Portability Test

1. Imagine a fresh workspace with a binary you have never analyzed
2. Would this improvement be useful on that workspace?
3. If yes -> pass
4. If no -> the improvement is workspace-specific, REJECT

Both tests are HARD gates. Do not propose or implement improvements that fail
either.

## Rejection Protocol

When an improvement fails a gate, do NOT silently drop it. Instead:

1. **Identify the kernel of value** -- what general principle is hiding
   inside the narrow fix?
2. **Rewrite as the principle** -- express it without any workspace-specific
   details
3. **Re-test** both gates on the rewritten version
4. **If it still fails after 2 rewrites**, defer it with a documented reason
   rather than adding workspace-specific clutter

## Anti-Patterns

| Anti-Pattern | Why It Is Wrong | How to Fix |
|---|---|---|
| Table of specific function names as a rule | Instance enumeration, not portable | Extract the API pattern or code structure that makes those functions interesting |
| Module-specific scanner tuning | Won't help on a different binary | Identify the module *characteristic* (e.g., high COM density) and tune based on that |
| Error string matching | Fragile; strings change across versions | Detect the error *class* (exit code, exception type, structured `ErrorCode`) |
| Config values without evidence | Cargo-cult tuning | Tie every value to a measurement: "timeout was X, operation took Y, new value is Z" |
| New helper for a one-off operation | Over-engineering | Only add a shared helper if the pattern recurred 2+ times or is structurally shared across callers |
| Modifying scanner scripts from a single false positive | One instance is not a pattern | Wait for 2+ instances of the same *class* of false positive, then fix the class |
| "When analyzing [specific binary], do X" | Tied to this workspace | "When analyzing [binary characteristic], do X" |
| Hard-coded paths, registry keys, or API names in rules | Won't exist on other workspaces | Use patterns: "registry-backed state", "file-based IPC", "elevated service" |

## Quality Bar and Mechanism Constraints

The quality bar (0-10 scoring, must score >= 9 to implement), the scoring
dimensions, the mechanism constraints (prohibited naive heuristics, fragile
mechanisms, symptom fixes; required structural enforcement, self-referential
checks, ISA-level pattern matching, parameter respect, complete data flow
tracing), and the 6-step per-phase validation loop live in
`implementation-protocol.md` (`alwaysApply: true`).

## Improvement Lifecycle

1. **Identify** during session (failures, workarounds, gaps)
2. **Generalize** to a class of problems (substitution test)
3. **Validate portability** (workspace portability test)
4. **Cross-reference** against existing helpers, skills, rules, and docs
5. **Propose** with concrete evidence and priority ranking
6. **Approve** before modifying runtime code
7. **Implement** following `runtime-authoring-discipline.md` and `AGENTS.md`
8. **Verify** with regression unit tests and live smoke tests

## Improvement Record Requirements

When recording an implemented or deferred improvement, capture:

- `generalization_test`: The substituted scenario proving generality
- `portability_scope`: One of `"all_workspaces"`, `"workspaces_with_ipc"`,
  `"workspaces_with_exports"`, or `"workspaces_with_dynamic_verification"`
