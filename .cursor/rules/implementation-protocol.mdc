---
description: Implementation protocol for runtime-behavior changes in the DeepExtract runtime. Enforces root-cause analysis, independent skeptic-scored fixes (>=9/10), smoke tests, unit tests, and phase re-run verification. Prohibits naive heuristics, fragile mechanisms, and symptom fixes.
alwaysApply: true
---

# Implementation Protocol

## Scope and Trigger Threshold

This rule governs every implementation that alters runtime behavior in the
DeepExtract runtime. It applies to changes in `.claude/helpers/`,
`.claude/skills/*/scripts/`, `.claude/agents/`, `.claude/commands/`, scanner
prompts, and any code change that fixes a defect or adds behavior.

The trigger threshold is a reasoning question: does this change alter what a
script or agent does at runtime? If yes, the full protocol applies. If no,
the lighter path applies.

### Excluded (lighter path)

Pure-prose rule additions, documentation files, comments, and formatting
changes do not alter runtime behavior. They follow the Lighter Path described
below.

### Lighter Path for Prose-Only Changes

When the change is pure rule or documentation prose with no script or agent
behavior change, the protocol collapses to:

1. Root-cause statement (one sentence explaining why the prose is needed)
2. Generalization gates (substitution + workspace portability)
3. Cross-reference check against existing rules and helpers

No skeptic subagent, no smoke test, no unit test, no phase re-run. There are
no scripts to test.

### Single-Step Implementation Path

For single-file, single-edit changes that alter runtime behavior, the 6-step
loop collapses to:

1. Root-cause statement
2. Skeptic score >= 9 from an independent reviewer/subagent
3. Smoke test and unit test the changed script

No tiered gates, no phase re-run, no cross-phase issue log. The full 6-step
loop applies only to multi-phase workflows.

## Root-Cause Analysis Before Fix

Before writing any fix, the agent MUST:

1. Reproduce the issue in isolation. Call the same script with the same
   arguments outside the workflow. Capture exact stdout, stderr, exit code.
2. Read the source code of every helper, skill, or command file the issue
   involves. Trace from entry point to the divergence point.
3. Form a root-cause hypothesis: a single-sentence WHY, citing a specific
   code location and mechanism.
4. Distinguish root cause from symptom. A root cause is the underlying
   defect that, if fixed, eliminates the issue AND all downstream
   manifestations. A symptom is the observed failure. A fix that suppresses
   the symptom without addressing the root cause is INVALID.
5. Test: "If I fix this, does the same class of issue recur for a different
   module, function, or input?" If yes, the hypothesis is a symptom, not a
   root cause.
6. Check shared-infrastructure impact. If the root cause is in a shared
   helper, the fix MUST apply at the shared layer and MUST work for all
   callers.
7. Run the generalization gates (substitution + workspace portability) on
   the root-cause hypothesis. If the hypothesis fails either gate, it is
   too narrow; broaden it.

## Generalization Gates

Every fix MUST pass BOTH gates before implementation.

### Gate 1: Substitution Test

1. Take the session-specific details (module, function, error, vulnerability
   type).
2. Replace them with completely different values from a different domain.
3. If the fix still helps, pass.
4. If the fix becomes useless, REJECT and rewrite as the general principle.

### Gate 2: Workspace Portability Test

1. Imagine a fresh workspace with a binary the agent has never analyzed.
2. Would this fix be useful on that workspace?
3. If yes, pass.
4. If no, the fix is workspace-specific. REJECT or scope it with a condition.

Both gates are HARD. Do not implement fixes that fail either.

## Mechanism Constraints

### Prohibited Mechanisms

Do NOT implement any of the following. If a fix relies on one, reject it and
require a structural alternative.

**Naive heuristics:**

- Keyword matching on free-text fields
- String pattern matching on function names
- Inference from naming conventions
- Numeric thresholds without measurement evidence

**Fragile mechanisms:**

- Manual prompt assembly by LLMs
- Coordinator behavioral instructions that depend on LLM compliance
- Whitelist validation where blacklist suffices
- Opt-in enforcement where mandatory is needed
- Iterative edge-case patch ladders (appending regexes, special cases, or
  black-box perturbation fallbacks round after round to defend an
  undecidable heuristic instead of replacing it with a strict fail-closed
  structural invariant)

**Symptom fixes:**

- Patching a single instance of a bug class without addressing the class
- Adding a check for a specific function name
- Tuning a threshold without measurement

### Required Mechanisms

Prefer these mechanisms. They are deterministic, structural, and do not
depend on LLM compliance.

**Structural enforcement:**

- Put protocols in agent definitions or alwaysApply rules, not in
  coordinator-assembled user prompts
- Use deterministic DB queries, not string matching on decompiled code
- Use structured boolean flags, not free-text keyword detection

**Self-referential checks:**

- Verify scanner output against scanner output, not against external
  artifacts that may not exist or may be stale

**ISA-level pattern matching:**

- x86/x64 instruction mnemonics (`cmp`, `test`, `jcc`) are deterministic ISA
  encodings, not heuristics
- Register width verification is structural, not heuristic
- Regex matching `cmp`/`test` followed by `jcc` matches the ISA's conditional
  branch encoding, not a content guess

**Parameter respect:**

- When a user requests `--depth 6`, the pipeline must respect that
  parameter at every stage. Ignoring it is a bug, not a design choice.

**Complete data flow tracing:**

- A finding about an unchecked value is not complete until the producer of
  that value has been identified and read. Stopping at the consumer
  produces false positives when an intermediate function rebuilds the data
  with consistent bounds.

## Quality Bar

Score from 0 to 10. Start at 0 and earn points. Do not start at 10 and
deduct. Score each component independently, then provide an overall score
with per-point justification.

A fix must score >= 9 to be implemented. A score below 9 means the fix
introduces fragility, misses the root cause, or relies on a mechanism that
will not generalize.

### Scoring Dimensions

| Dimension | Weight | What earns points |
|---|---|---|
| Root-cause depth | 3 | Traces to the structural defect, not the symptom. Identifies why the system produced the failure, not just what failed. |
| Mechanism quality | 3 | Uses structural enforcement (system prompt, DB queries, structured flags). Avoids heuristics (keyword matching, name inference, thresholds without evidence). |
| Generalization | 2 | Passes both gates (substitution + portability). Covers the class of problems, not the specific instance. |
| Completeness | 2 | Addresses all failure modes in the class. Does not leave gaps that require follow-up fixes. Verifies implementation with tests and smoke tests. |

## Skeptic-Scored Fix

Before implementing a non-trivial runtime-behavior fix, launch an independent
foreground reviewer subagent (e.g., `security-auditor` or dedicated verifier).
The skeptic receives:

- The observed symptom (exact error or output)
- The root-cause hypothesis
- The proposed fix (code diff or description)
- The source code of the affected file(s)

The skeptic verifies ALL 7 criteria and returns a score from 0 to 10.

### 7-Criterion Skeptic Rubric

| # | Criterion | Points | What earns points |
|---|---|---|---|
| 1 | Root cause validity | 0 or 2 | Is the identified root cause the underlying defect? Score 0 if it is a symptom. |
| 2 | Fix completeness | 0 or 2 | Does the fix eliminate the root cause on ALL code paths? Are there other callers still affected? |
| 3 | No symptom masking | 0 or 1 | Does the fix address the defect itself, not suppress the observable failure? |
| 4 | No naive heuristics | 0 or 1 | Forbidden: string-name matching, magic numbers without derivation, thresholds not from observed state, name-based detection, hardcoded module-specific constants in shared helpers. |
| 5 | No regressions | 0 or 1 | Does the fix break existing behavior for other modules, scanners, or code paths? |
| 6 | Portability | 0 or 1 | Does the fix work across all AI scanners and skills sharing the affected infrastructure? |
| 7 | Edge cases | 0 or 2 | Empty inputs, missing fields, cross-module dependencies, Windows path and encoding quirks. |

### Skeptic Return Contract

The skeptic MUST return a JSON object:

```json
{
  "score": 0,
  "root_cause_valid": false,
  "fix_completeness": "...",
  "symptom_masking": "none|<desc>",
  "heuristics": "none|<list>",
  "regressions": "none|<list>",
  "portability": "...",
  "edge_cases": "...",
  "generalization_substitution": "pass|fail: <reason>",
  "generalization_portability": "pass|fail: <reason>"
}
```

If score < 9: revise the fix and re-score. Do not implement below 9.
If score >= 9: implement the fix. Never self-assert a skeptic score without
running an independent review.

### Skeptic Failure Handling & Anti-Looping Circuit Breaker

When the skeptic returns non-JSON, returns score < target bar (default `>= 9`)
after **2 revisions** (3 total skeptic runs: initial + Rev 1 + Rev 2), or
returns `UNRESOLVED`:

- **Hard stop on incremental patching:** Do NOT launch R4+ incremental
  patches on the same mechanism. Reaching 2 failed revisions is a
  mandatory **STOP-AND-PIVOT** gate, not permission to loop indefinitely.
- **Early non-convergence / whack-a-mole trigger:** Stop patching even
  earlier if scores plateau or oscillate across two consecutive revisions,
  drop after a revision, new counterexamples keep breaking newly added
  edge-case patches, or code/spec size balloons with special cases. That
  pattern proves the mechanism itself is structurally flawed.
- **Mandatory response (choose one -- NEVER hobble the skeptic):**
  1. **Architectural Pivot (Fail-Closed Simplification):** Abandon the
     failing heuristic or patch ladder and replace it with a smaller,
     strictly fail-closed structural invariant (returning safe/inconclusive/
     escalate on ambiguous cases instead of guessing). A genuine
     architectural redesign gets **one** fresh max-2-revision budget; if
     that also fails, defer immediately.
  2. **Defer & Unblock Siblings (No Head-of-Line Blocking):** Mark the
     item `NOT_VERIFIED` / deferred, record the skeptic's verdict verbatim
     and the structural reason it did not converge, and **immediately
     finalize all already-cleared sibling fixes/tracks** so one stuck item
     never blocks verified work.
- **Forbidden loop-breaking shortcuts:** Never self-assert a passing score,
  never instruct a fresh-eyes skeptic to ignore a class of defects or
  soften the rubric, and never expand a single-defect fix into a
  multi-stage rewrite mid-loop.
- **Multi-track & multi-round context hygiene:** When auditing large plans
  or multi-track changes, run skeptic tracks sequentially (or bounded) and
  have each skeptic persist its full JSON scorecard to disk while returning
  only its score and concise blockers to the coordinator.

## 6-Step Per-Phase Validation Loop (Multi-Phase Workflows)

For multi-phase workflows (scanner runs, audit batches, pipelines), each
phase executes steps 1 through 6. A phase is "cleared" when Step 6 confirms
zero issues at Tier 1.

### Step 1: Run the Phase

Execute per the command or agent spec. Persist workspace artifacts cleanly
under the run directory (`manifest.json`, `<step>/results.json`,
`<step>/summary.json`).

### Step 2: Smoke Test (Tier 1 Gate)

Immediately after the phase produces output:

a. Run every helper script the phase called, standalone, with the same
   arguments. Confirm output matches what the phase recorded.
b. Check workspace artifacts exist at expected paths.
c. Check JSON outputs parse and contain expected top-level keys (`"status"`).
d. Check `manifest.json` shows every expected step succeeded cleanly.

If smoke test passes, proceed to Step 3. If it fails, the failure IS the
issue.

### Step 3: Isolated Experiment to Root Cause

For each issue found in Step 2:

a. Reproduce in isolation. Call the same script with the same arguments
   outside the workflow. Capture exact stdout, stderr, exit code.
b. Read the source code of every helper, skill, or command file the phase
   invoked. Trace from entry point to the divergence point.
c. Form a root-cause hypothesis: a single-sentence WHY, citing a specific
   code location and mechanism.
d. Distinguish root cause from symptom (see Root-Cause Analysis above).
e. Check shared-infrastructure impact. If the root cause is in a shared
   helper, the fix MUST apply at the shared layer and MUST work for all
   callers.
f. Run the generalization gates on the root-cause hypothesis. If the
   hypothesis fails either gate, broaden it.

### Step 4: Skeptic-Scored Fix

Launch an independent skeptic review per the Skeptic-Scored Fix section
above. Do not implement below score 9.

### Step 5: Verify the Fix (Three Modalities)

a. **Smoke test**: re-run the same script with the same arguments that
   originally triggered the issue. Confirm the issue no longer occurs.
b. **Unit test**: run `.claude/tests/` for the affected module. If no test
   exists for the specific code path, write a minimal test that exercises
   the fix. The test MUST fail without the fix and pass with it.
c. **Phase re-run**: re-run the entire phase and confirm it produces
   correct output with no issues. This is the authoritative check.

If any modality fails: the fix is incomplete. Return to Step 3.

### Step 6: Clear the Phase

After Step 5 passes for all issues:

- Re-run the Tier 1 smoke test (Step 2) on the complete phase output.
- If zero issues: mark the phase CLEARED. Proceed to the next phase.
- If any issue remains: return to Step 3.

### Iteration Budget

Max 5 issue-fix iterations per phase, and max 2 skeptic revisions per
individual fix or audit track (see Skeptic Failure Handling & Anti-Looping
Circuit Breaker). If reached without clearing -- or if scores oscillate
across consecutive rounds -- STOP, unblock already-cleared sibling work, and
report which issues remain, why the current mechanism did not converge, and
the recommended architectural pivot. Do not silently exceed the budget.

## Tiered Gate Architecture

The gate architecture is tiered, not flat.

### Tier 1: Phase-Local Gates (Cheap, Deterministic)

Run after each phase:

- Artifact existence: does the expected `results.json` or `summary.json`
  exist?
- Schema check: does the JSON parse and contain expected top-level keys?
- Manifest registration: does `manifest.json` record step completion?

These are deterministic and fast. A Tier 1 gate failure is a workflow
issue, not a security finding. Fix it deterministically.

### Tier 2: Cross-Phase Verification (Run Before Final Report)

Verify cross-cutting consistency across phases (all expected steps
completed, findings deduplicated, schemas valid, no unresolved blockers).
Trace any failure to the specific producing phase, fix at that phase, and
re-run that phase's Tier 1 gate plus cross-phase checks.

### Tier 3: Security Verification (For Security Claims Only)

Security skeptics evaluate the FINDING (reachability, data flow, assembly
evidence, root cause), not workflow plumbing. Do NOT conflate security
skepticism with workflow validation.

## Verification Evidence

For runtime-behavior changes, record concrete verification evidence rather
than bare claims:

1. Exact smoke test command and observed output/exit code.
2. Regression unit test path and `pytest` result proving it fails without
   the fix and passes with it.
3. Phase re-run output path (for multi-phase workflows).

## Fresh-Eyes Principle

When scoring or evaluating, approach the work as if seeing it for the first
time. Do not anchor on prior scores or prior reasoning. Re-examine the code,
re-read the findings, re-trace the data flow. If prior reasoning was wrong,
say so.
