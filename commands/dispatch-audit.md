# Dispatch Table Security Audit

## Overview

AI-driven security audit of internal dispatch table implementations: discovers
function-pointer tables from IDA data xrefs, groups handler methods by table,
and launches LLM agents per table to find index out-of-bounds, null slot
invocation, write-what-where, type confusion, handler argument mismatch,
missing bounds checks, and race conditions.

Uses the 6-stage AI scanner pipeline with AI-driven scanner selection (triage
recommends which scanners per table based on structural signals), adversarial
prompting, and independent skeptic verification.  Coverage is tracked per
table slot.  Produces a ranked findings report with structured `.findings.json`
companion.

Usage:

- `/dispatch-audit <module>` -- audit all dispatch tables in the module
- `/dispatch-audit <module> --table <name>` -- audit a specific dispatch table
- `/dispatch-audit <module> --from-function <name>` -- focused audit of tables referenced by a known dispatcher
- `/dispatch-audit <module> --depth 5` -- override callgraph depth (default: 5)
- `/dispatch-audit <module> --scanner memory|taint|logic|all|auto` -- override scanner selection (default: auto)

## IMPORTANT: Execution Model

This command executes immediately.  Run the full pipeline and deliver the
completed report without pausing for confirmation.  Use the workspace handoff
pattern for all phases.


## Required Agent Execution Semantics

Any agent listed in `commands/registry.json` for this command is a required
workflow dependency unless explicitly documented as advisory. Required agents
MUST be launched as foreground subagents. If multiple required agents or groups
can run concurrently, launch multiple foreground subagents in one tool message;
do not advance until all return. Launch up to 8 parallel foreground subagents per iteration
(single tool message); when a batch completes, launch the next batch
of up to 8. There is NO limit on the total number of subagents. One
subagent per work unit (wave, function, group, method, finding).
Never merge work units into a single subagent. Run the workspace barrier
before downstream reporting, verification, comparison, validation
records, or scratchpad `DONE`. When resuming an existing
run, run the barrier or late-output migration check before trusting
prior reports, comparisons, or `DONE` state. Background subagents are only allowed
for advisory or exploratory work that does not gate completion or report
content.

## Status Messaging (MANDATORY)

Keep the user informed at every phase boundary.  Output a plain-text status
message **before** each phase starts and **after** it completes.  Messages
are 1-2 lines summarizing what is happening and what the phase produced.
Do NOT suppress status messages to "save time."

## Execution Context

> **IMPORTANT**: Script invocations like `python .claude/skills/.../script.py`
> run from the workspace root.  The scripts manage their own path setup.

## Step 0: Preflight Validation

Validate arguments using `helpers.command_validation.validate_command_args("dispatch-audit", {...})`.
If validation fails, report the errors to the user and stop.  On success, use
`result.resolved["db_path"]` for all subsequent skill script calls.

Create workspace run directory:
`.claude/workspace/<module>_dispatch_audit_<YYYYMMDD>T<HHMMSS>/`

## Subagent Compliance Checklist (MANDATORY)

Before proceeding with the pipeline, verify compliance at each subagent phase.
Violations invalidate the scan.

- [ ] Phase 2: Triage subagent launched via Task tool (NOT performed inline)
- [ ] Phase 2: Triage results written to `<run_dir>/triage/results.json`
- [ ] Phase 2: Manifest updated (`<run_dir>/manifest.json`) with triage step status
- [ ] Phase 3: One `dispatch-auditor` subagent launched per table group via Task tool
- [ ] Phase 3: Scanner subagents are NOT readonly (they need Shell for code reads)
- [ ] Phase 3: Scanner receives threat model + callgraph + preloaded code + db_path + reference paths
- [ ] Phase 3: Each scanner group's results persisted to `<run_dir>/scanner_<group>/results.json` and recorded in `<run_dir>/manifest.json`
- [ ] Phase 4: Separate `security-auditor` subagent launched per finding (NOT the scanner)
- [ ] Phase 4: Skeptic receives finding JSON + MUST_READ sub-callgraph + db_path + reference paths
- [ ] Phase 4: Each skeptic verdict persisted to `<run_dir>/skeptic_<finding>/results.json` and recorded in `<run_dir>/manifest.json`
- [ ] Phase 5: Workspace barrier passed before report writing

## Grind Loop Integration

This command uses the grind loop to ensure 100% slot coverage across
re-invocations when large modules exhaust the coordinator's context budget
in a single pass.

### Scratchpad Creation (after Phase 1)

After Phase 1 completes and table structure + batch splits are known, write
the session-scoped scratchpad at `.claude/hooks/scratchpads/{session_id}.md`:

```markdown
# Task: Dispatch audit <module> (<N> slots across <T> tables)

## Items
- [x] Phase 0-2: Threat model + context + triage
- [ ] Phase 3: scanner <table_or_batch_1> (<M> slots)
- [ ] Phase 3: scanner <table_or_batch_2> (<M> slots)
...one item per table or sub-batch...
- [ ] Phase 3.5: Coverage verification
- [ ] Phase 4-4.5: Skeptic verification
- [ ] Phase 5-6: Report + comparison

## Status
IN_PROGRESS
```

Phase 0-2 is pre-checked because those phases must complete before the
scratchpad can be created (table names come from Phase 1 output).

### Checkpoint Protocol

- After each Phase 3 table scanner completes and results are written to
  `<run_dir>/scanner_<table>/results.json`, **check off** that table item.
- After Phase 3.5 consolidation passes (or max_gap_rounds exhausted),
  check off "Coverage verification".
- After Phase 4-4.5 skeptic verification completes, check off
  "Skeptic verification".
- After Phase 5-6 report + comparison completes, check off
  "Report + comparison" and **set Status to DONE**.

### Resume Protocol (on re-invocation)

When the agent is re-invoked by the stop hook:

1. Read the workspace run dir path from
   `.claude/workspace/<module>_dispatch_audit_latest.txt`.
2. Read `<run_dir>/manifest.json` to identify completed workspace steps.
3. Read the scratchpad to find the first unchecked item.
4. For completed scanner tables: read their `results.json` files only if
   needed for downstream phases (consolidation, skeptic).
5. Resume from the first unchecked item -- do NOT re-run threat model,
   context, triage, or already-completed scanner tables.

## Steps

### Phase 0 -- Dispatch Threat Model

**Status (before):** `Building dispatch table threat model for <module>...`

```bash
python .claude/skills/dispatch-table-audit/scripts/build_dispatch_threat_model.py \
    <db_path> --json \
    --workspace-dir <run_dir> --workspace-step threat_model
```

**Status (after):** `Dispatch threat model: <T> tables, <S> total handler slots, <R> externally reachable, <C> co-indexed sets`

If no dispatch tables are found, report "Module has no internal dispatch
tables" and stop.

Read `<run_dir>/threat_model/summary.json` for compact stats.  Keep the
summary in coordinator context.

### Phase 0.5 -- Workspace Consistency Check (MANDATORY)

**Status (before):** `Checking workspace phase consistency...`

After Phase 0 completes, read `<run_dir>/manifest.json` and verify that all
completed phases were run AFTER their dependencies:

Dependency chain: `threat_model → context → triage → scanner_* → skeptic_*`

For each completed phase pair (dependency, dependent):
- if `dependent.updated_at < dependency.updated_at` → STALE

If any stale phase is detected:
- Re-run the stale phase and all downstream phases before continuing
- Log: `Re-running stale phases: [list] (predated threat_model by Xh Ym)`

If all phases are consistent (or no prior run exists): continue to Phase 1.

**Status (after):** `Consistency check: all phases current` or
`Re-running stale phases: [list]`

### Phase 1 -- Context Preparation (Per-Table Callgraphs)

**Status (before):** `Preparing per-table callgraph context (depth <N>)...`

```bash
python .claude/skills/dispatch-table-audit/scripts/prepare_dispatch_audit_context.py \
    <db_path> --depth <N> --with-code --json \
    --threat-model-path <run_dir>/threat_model/results.json \
    --workspace-dir <run_dir> --workspace-step context
```

For focused dispatcher-function audits, use the direct context shortcut instead
of `--threat-model-path`:

```bash
python .claude/skills/dispatch-table-audit/scripts/prepare_dispatch_audit_context.py \
    <db_path> --depth <N> --with-code --json \
    --from-function <dispatcher_function> \
    --workspace-dir <run_dir> --workspace-step context
```

This shortcut discovers tables referenced by the dispatcher and then builds the
same per-table callgraph context with synthetic dispatch edges. Use it only when
the user supplied `--from-function`; otherwise run the full Phase 0 threat model.

**Status (after):** `Context: <T> tables, <MR> total MUST_READ functions, <N> total nodes, <E> synthetic dispatch edges`

Read `<run_dir>/context/summary.json`.  Keep the summary in coordinator context.

### Phase 2 -- Quick Triage (MANDATORY)

**Status (before):** `Running triage assessment for <T> dispatch tables...`

Launch a `security-auditor` subagent (via Task tool, NOT inline) with:
1. The threat model content (read `<run_dir>/threat_model/results.json`)
2. The per-table callgraph structures (read `<run_dir>/context/results.json`,
   strip `preloaded_code` to keep triage cheap)

Prompt the triage subagent:

> "For each dispatch table in the audit context, assign a priority
> tier: high, medium, or low.  Be conservative -- if unsure, assign high.
> ALL tables will be scanned regardless of tier; the tier determines scan
> depth and launch order, NOT inclusion/exclusion.
>
> For each table, also recommend which scanner type is most appropriate:
> - `logic` -- for index-bound checks, null-slot dispatch, write-what-where,
>   type confusion between co-indexed tables, race conditions in table
>   population vs. dispatcher registration
> - `memory` -- for buffer overflows in handlers, integer overflow in index
>   calculation, heap corruption via handler arguments
> - `taint` -- for tracing attacker-controlled indices from external entry
>   points through dispatchers into handlers
> - `all` -- run all scanners (for high-complexity tables with mixed signals)
>
> Structural signals to consider:
> - Table in .data (writable) vs .rdata (read-only) segment
> - Co-indexed table set membership (parallel array mismatch risk)
> - Reachability from external entry points (hops to dispatcher)
> - Slot count vs. populated count (sparse table risk)
> - Dispatcher complexity (inline bounds check vs. none)
> - Handler signature consistency across slots
>
> Return JSON: `{status: 'ok', triage: [{table_name, table_address,
> priority: 'high|medium|low', recommended_scanner: 'logic|memory|taint|all',
> reasoning, slot_priorities: [{slot_index, handler_name, priority, reasoning}],
> structural_risk_assessment: {...}}],
> counts: {high, medium, low, total}}`
>
> **Structural Risk Assessment** (MANDATORY for each HIGH table):
>
> For each HIGH-priority table, enumerate structural risks:
> 1. **Writability**: Is the table in .data (mutable at runtime)?
> 2. **Bounds enforcement**: Does the dispatcher verify index < slot_count?
> 3. **Null slot handling**: Does the dispatcher check for NULL before call?
> 4. **Co-indexed integrity**: Do parallel tables have matching slot counts?
> 5. **Population timing**: Is the table fully populated before dispatcher
>    registration (race-free)?
> 6. **External reachability**: How many hops from nearest entry point?
>
> Include `structural_risk_assessment` in triage JSON.
>
> For each table, also classify the attacker position required to reach
> the dispatcher:
> - `unauthenticated_remote` -- dispatcher reachable from network with no credentials
> - `authenticated_remote` -- dispatcher behind auth checks
> - `upstream_response` -- dispatcher processes responses from external servers
> - `persisted_data` -- dispatcher processes stored/loaded data
> - `local_user` -- dispatcher reachable only from local process
>
> Base classification on the dispatcher's callgraph reachability from
> entry points. Include `attacker_position` in per-table triage JSON."

Write triage results to `<run_dir>/triage/results.json`.

**Multi-pass orchestration:** After triage, group tables by
`attacker_position`. Launch scanner waves by position priority
(`unauthenticated_remote` first). Tables within the same position are
scanned in their triage-priority order (high before medium before low).

**Status (after):** `Triage: <H> high, <M> medium, <L> low priority tables; scanners: <logic_count> logic, <mem_count> memory, <taint_count> taint, <all_count> all`

ALL tables proceed to Phase 3.  Triage determines scan order, depth, and
scanner selection -- never exclusion.  High-priority tables launch first at
full depth.  Low-priority tables launch after at reduced depth
(`unlikely_group_depth`, default 3, from `config/defaults.json`).

When `--scanner` is specified by the user, it overrides the triage
recommendation for all tables:
- `auto` (default): use per-table triage recommendation
- `memory|taint|logic`: force that scanner for all tables
- `all`: run all scanner types for all tables

**Protocol violation:** Excluding any table from Phase 3 scanning based on
triage priority.  Every table MUST be scanned.

### Phase 2.5 -- Global Flag Lifecycle Check (Conditional)

**Status (before):** `Checking global flag lifecycle for flag-conditional dispatchers...`

This check is MANDATORY when ANY dispatcher's bounds check or dispatch logic
references a global flag variable (pattern: `if (g_initialized && index < count)`
or `if (!g_ready) return ERROR`).

For each flag in dispatcher code:

1. Read all write sites.  For each write site, read the function's code via
   `extract_function_data.py`.
2. Trace the initialization chain from `ServiceMain` or `DllMain` forward to
   determine whether the flag is set BEFORE the dispatcher becomes reachable
   from external entry points.
3. Set `always_set_before_dispatch_reachable: true/false` in the flag record.
4. If `true`: pass as context data to the scanner.  The scanner decides whether
   the "uninitialized" path is runtime-reachable.
5. If `false` or unknown: pass as context data.  The scanner must read the
   initialization code to determine if the bypass is reachable.

**Status (after):** `Flag check: <N> dispatchers with conditional bypass` or
`No flag-conditional dispatchers found`

### Phase 3 -- Deep Analysis (Parallel Per-Table)

**Status (before):** `Launching dispatch auditor for <T> tables as joined foreground subagents (self-driving, max depth <N>)...`

**Scanner Selection** (MANDATORY):

For each table, determine the scanner type from:
1. User override (`--scanner` flag) if not `auto`
2. Triage recommendation (`recommended_scanner`) if `auto`

Map scanner types to subagent types:
- `logic` → `logic-scanner`
- `memory` → `memory-corruption-scanner`
- `taint` → `taint-scanner`
- `all` → launch one foreground subagent of each type for the same table in one tool message; do not advance until all three return

**Table Size Cap (MANDATORY):**

Before launching scanners, check slot count for each table:
- `slot_count > scanner_group_max_methods` (default: 20, from `config/defaults.json`)

When splitting: order slots by triage priority (HIGH first), partition into
sub-batches of ≤ `scanner_group_max_methods`, name as `<table>_batch_N`.

For ALL tables (high-priority first, low-priority at `unlikely_group_depth`),
launch a foreground `dispatch-auditor` subagent via Task tool. Launch multiple table groups as foreground subagents in one tool message; do not advance until all return
(multiple Task calls in a single message).

**CRITICAL: Launch exactly ONE scanner Task per table (or per sub-batch when
the table exceeds the configured cap, or per scanner type when `all` is
selected). NEVER merge multiple tables into a single Task.**

Each subagent receives:

1. **Threat model content** -- read `<run_dir>/threat_model/results.json`
2. **Table callgraph** -- the specific table's callgraph from `<run_dir>/context/results.json`
3. **Preloaded code** -- depth 0+1 MUST_READ functions from `preloaded_code`
4. **db_path** -- for on-demand code retrieval via Shell
5. **Reference material paths**:
   - `.claude/skills/dispatch-table-audit/reference/dispatch_vulnerability_patterns.md` (if exists)
   - `.claude/skills/ai-memory-corruption-scanner/reference/vulnerability_patterns.md`
   - `.claude/skills/ai-memory-corruption-scanner/reference/decompiler_pitfalls.md`
6. **max_depth** parameter (full depth for high/medium priority; `unlikely_group_depth` for low)
7. **Dispatch-specific context**:
   - Dispatcher decompiled code (from threat model `dispatcher_code`)
   - Co-indexed table set information (which tables are parallel arrays)
   - Table segment (.data vs .rdata) and writability
   - Coverage requirements (slot list that must be accounted for)
8. **Vulnerability focus instructions** based on scanner type:
   - `logic`: Focus on index validation gaps, null-slot dispatch, write-what-where
     (table in .data), type confusion between co-indexed tables, handler argument
     mismatch, race conditions in table population timing.
   - `memory`: Focus on integer overflow in index calculation, buffer overflow
     in handler arguments, heap corruption via dispatcher-to-handler argument
     forwarding, use-after-free in table slot replacement.
   - `taint`: Focus on tracing attacker-controlled index values from entry point
     through dispatcher into handler selection, tainted arguments forwarded
     from dispatcher to handler, trust boundary between dispatcher's bounds
     check and handler's assumption about validated input.
9. **Parallel Table Mismatch Analysis** (MANDATORY when co-indexed sets exist):
   For each co-indexed table set, the scanner MUST:
   - Compare slot counts across all tables in the set
   - Verify type compatibility of corresponding slots
   - Check whether one table is populated/depopulated independently of its pair
   - Report any mismatch as a potential type confusion vulnerability
10. **Scanner output persistence (MANDATORY)**: The scanner writes results to
    `<run_dir>/scanner_<table>/results.json`. The result schema must include:
    - `findings[]` with `evidence: { code_lines: [...] }`
    - `false_leads[]` with `code_excerpt` field (3-5 lines proving code was read)
    - `coverage_report: { slots_in_table, slots_analyzed, slots_covered }`
11. **Depth instruction** (include verbatim in the scanner prompt):
    "You MUST read callees to depth {max_depth}. Read MUST_READ functions
    at ALL depths where the callgraph context shows they exist."
12. **Multi-facet finding instruction** (include verbatim):
    "When the same handler exhibits MULTIPLE distinct vulnerability
    primitives (e.g., OOB table index AND size/write mismatch AND
    type confusion), report EACH as a SEPARATE finding."

The scanner returns findings, false_leads, and a `coverage_report` with
`functions_read` (list of function names), `depth_reached`, and
`unchecked_classes`.

The scanner drives its own depth expansion via Shell.  Do NOT batch-fetch code
for the scanner.  Do NOT launch a second scanner instance for deeper depths.

**Escalation handling:** If a scanner returns `status: "needs_escalation"`,
resolve the request and resume the SAME instance via `Task(resume=<agent_id>)`.
Provide ONLY the requested data -- no analysis, no summaries.

**Status (after):** `Scanner complete: <F> findings across <T> tables, <FL> false leads, <S> slots analyzed`

Collect findings from all table scanners.

### Phase 3.5 -- Coverage Loop (MANDATORY — blocks until 100% or explicit failure)

**Status (before):** `Verifying slot coverage...`

The coverage loop guarantees that every dispatch table slot in the threat model
is accounted for with code evidence.  It runs up to `max_gap_rounds`
(default 3, from `config/defaults.json`) iterations.

```
round = 0
LOOP:
  1. Consolidate all scanner results:
     Load `<run_dir>/manifest.json` and every `<run_dir>/scanner_*/results.json`
     via `helpers.workspace.read_results()` and write the merged summary to
     `<run_dir>/coverage_summary_round_<round>.json`.

  2. Compute coverage from the consolidation:
     - all_slots = full slot set from threat_model (all tables, all handler slots)
     - covered_with_evidence = slots in findings (with evidence) ∪
       false_leads (with code_excerpt)
     - uncovered = all_slots - covered_with_evidence

  3. IF uncovered is empty:
     → PASS. Status: "Coverage: 100% (<N>/<N> slots with code evidence)"
     → Proceed to Phase 4.

  4. IF round >= max_gap_rounds:
     → INCOMPLETE. Status: "Coverage: <covered>/<total> (<pct>%).
       UNCOVERED after <round> rounds: [list]"
     → Proceed to Phase 4 with partial coverage.
     → Report MUST include ## Uncovered Slots section.

  5. OTHERWISE (gaps remain, rounds left):
     a. Collect all uncovered slots grouped by table.
     b. Batch into groups of ≤ scanner_group_max_methods.
     c. Launch ONE fresh dispatch-auditor Task per batch with:
        - uncovered slot handler list as the explicit function set
        - threat model signals + preloaded code from context/results.json
        - db_path + reference paths
        - "Produce a findings or false_leads entry for EVERY slot handler.
          Read each handler's code via extract_function_data.py.
          No slot may be silently omitted."
     d. Write to <run_dir>/coverage_gap_round_<round>/results.json
     e. round += 1
     f. GOTO LOOP
```

**FORBIDDEN: Coordinator Inline Review as Coverage Gap Resolution**

The coordinator MUST NOT perform code review as a substitute for scanner Task
invocations.  The following are forbidden:
- Reading uncovered function code via Shell or Read tools in coordinator context
- Making inline "safe/unsafe" judgments about uncovered functions
- Marking handlers as "trivial" without scanner code evidence

Do NOT resume the original scanner (`Task(resume=...)`) for coverage gaps.
Fresh Tasks start with a clean context budget focused on the gap set.

### Phase 4 -- Skeptic Verification

**Status (before):** `Verifying <F> findings with independent skeptic...`

For EACH finding, launch a SEPARATE `security-auditor` subagent with:

1. The finding JSON (complete, including `verification_subgraph`)
2. The MUST_READ sub-callgraph from `<run_dir>/context/results.json`
3. `extract_function_data.py` command template with `db_path`
4. Explicit permission to read any function beyond `must_read`
5. Reference material paths

Skeptic prompt:

> "You are an independent skeptic verifier for a dispatch table security
> audit finding.  Determine whether this finding is TRUE_POSITIVE,
> FALSE_POSITIVE, or UNRESOLVED by independently reading and analyzing the code.
>
> **Verdict selection guidance:**
> - `TRUE_POSITIVE`: You independently confirmed the vulnerability exists
>   using code and assembly readable from the current analysis DB.
> - `FALSE_POSITIVE`: You independently refuted the vulnerability using
>   positive evidence in readable code within the current DB. The refutation
>   must cite specific assembly instructions or code logic that prevents
>   the vulnerability.
> - `UNRESOLVED`: You cannot confirm or refute the vulnerability because
>   a critical dependency is in a module NOT in the current analysis DB
>   (cross-module dependency). UNRESOLVED is the correct verdict when the
>   finding's truth depends on the behavior of a function you cannot read.
>   Do NOT use FALSE_POSITIVE for cross-module dependencies you cannot
>   verify; use UNRESOLVED instead.
>
> [Finding JSON]
>
> Apply these 5 criteria:
> 1. BOUNDS CHECK: Re-read the dispatcher code.  Is the index truly unchecked,
>    or is there a bounds check the scanner missed?  Check assembly.
> 2. NULL SLOT HANDLING: Is the null-slot path truly reachable, or does the
>    dispatcher verify non-null before indirect call?
> 3. REACHABILITY: Is the vulnerable path actually reachable from an external
>    entry point through the dispatcher?  Check for dead code or conditional
>    compilation.
> 4. EXPLOITABILITY: Write the exact trigger sequence (entry point, index
>    value, arguments) that reaches the vulnerable slot.  If you cannot,
>    explain why.
> 5. IMPACT DEMONSTRATION: What specific security-relevant behavior changes
>    when the dispatch mismatch is triggered? Do not accept "wrong handler
>    called" without showing what the wrong handler does with the mismatched
>    arguments and what crash, corruption, or unauthorized action results.
>    If the wrong handler happens to handle the arguments safely, state that.
> 6. INITIALIZATION AWARENESS: Are there runtime guards (null checks on
>    table entries, bounds checks on the selector before table lookup) that
>    prevent the dispatch mismatch from occurring? State whether the
>    vulnerable dispatch path requires specific preconditions (non-default
>    configuration, specific record types, etc.).
> 7. COMPARATIVE ANALYSIS: Do other dispatch tables in the same module
>    handle the same selector correctly? If yes, describe the difference
>    (e.g., table A has 57 entries covering the selector while table B has
>    only 55). If the buggy table is the only one, state that.
> 8. TABLE INTEGRITY: For co-indexed table findings: independently verify
>    the slot count mismatch or type confusion claim by reading both tables'
>    population code.
>
> CONSIDER YOU MAY BE WRONG.  FULLY TEST ALL OTHER POSSIBILITIES.
> Use at least 2 independent methods: (1) decompiled code, (2) assembly."

**Status (after):** `Skeptic: <TP> TRUE_POSITIVE, <FP> FALSE_POSITIVE`

### Phase 4.5 -- Dismissal Verification (Conditional)

**Status (before):** `Checking dismissed items for verification...`

Launch dismissal skeptics ONLY if any of these criteria are met:
1. A table slot was flagged HIGH-priority by triage but dismissed as a false lead
2. A co-indexed table member was dismissed without verifying all parallel tables
3. A `false_leads[]` entry has no `code_excerpt` (scanner did not read the code)

For each qualifying dismissal, launch a `security-auditor` subagent:

> "The scanner dismissed [handler] in table [table_name] as a false lead:
> '[dismissal_reason]'.  Independently verify whether the dismissal is
> correct.  Check ALL dispatch table vulnerability classes."

**Status (after):** `Dismissal check: <N> dismissals verified, <R> reversed to findings`

If any dismissal is reversed, add the reversed item to findings before Phase 5.

## Report and Comparison Checklist (MANDATORY)

Before considering the command complete, verify the following.  Violations
invalidate the scan.

- [ ] Phase 5a: Markdown report written to
      `extracted_code/<module>/reports/dispatch_audit_<YYYYMMDD_HHMM>.md`
- [ ] Phase 5b: Companion `.findings.json` written alongside the report
      (same stem, `.findings.json` extension)
- [ ] Phase 6: Cross-report comparison executed -- either (a)
      `## Previous Findings Comparison` appended to report and comparison
      summary presented to the user, or (b) "First dispatch audit for this
      module" stated explicitly

**Protocol violations:**

- Presenting findings in chat without writing the report and companion to disk
- Writing only the `.md` report without the `.findings.json` companion
- Skipping Phase 6 (comparison) without explicitly stating "First scan" when
  no previous report exists
- Considering the audit complete after Phase 4 (skeptic verification)

### Phase 5 -- Report

**Step 0 (BLOCKING): Run workspace validation barrier.**

Validate the workspace run directory with `helpers.workspace_validation.validate_workspace_run("<run_dir>")` and confirm `<run_dir>/manifest.json` records completed `threat_model`, `context`, `triage`, all `scanner_*`, and all `skeptic_*` steps.

If validation fails or any step artifact is missing:
1. Inspect the reported validation issues and missing `<run_dir>/<step>/results.json` files
2. Re-run or persist the missing step results via `helpers.workspace.write_results()` + `update_manifest()`
3. Re-run `validate_workspace_run("<run_dir>")`
4. Do NOT proceed to report writing until validation passes

**Status (before):** `Writing dispatch table audit report...`

Write markdown report to `extracted_code/<module>/reports/dispatch_audit_<YYYYMMDD_HHMM>.md`.

Report structure:

1. **Executive Summary** -- module, table count, slot count, finding count,
   overall severity
2. **Dispatch Table Overview** -- per-table: address, segment, slot count,
   dispatcher(s), reachability
3. **Per-Table Analysis** -- per-table: handlers analyzed, findings, clean slots
4. **Parallel Table Mismatch Analysis** -- co-indexed sets with slot count
   comparison, type compatibility assessment, population synchronization status
5. **Findings (Ranked)** -- each finding with severity, call chain, evidence,
   exploitation, remediation
6. **False Leads** -- dismissed hypotheses with reasoning
7. **Coverage Summary** -- slots analyzed, MUST_READ coverage, depth reached
8. **Provenance** -- workspace path, DB path, timestamp

### Phase 5 Companion JSON

Write `.findings.json` companion alongside the report:

```json
{
  "scan_type": "dispatch_audit",
  "module": "<module>",
  "timestamp": "<ISO-8601>",
  "db_path": "<db_path>",
  "dispatch_tables": [...],
  "table_groups": {...},
  "true_positives": [...],
  "false_positives": [...],
  "false_leads": [...],
  "parallel_table_analysis": {...},
  "coverage_summary": {...},
  "provenance": {...}
}
```

### Phase 6 -- Cross-Report Comparison

**Status (before):** `Checking for previous dispatch audit reports...`

1. Use `helpers.report_comparison.discover_reports(f"extracted_code/{module}/reports", "dispatch")` to find previous
   `.findings.json` files with `scan_type: "dispatch_audit"` for the same module
2. If no previous report exists: state "First dispatch audit for this module"
3. Otherwise: load the most recent previous companion, run
   `compare_findings(current, previous)`, append `## Previous Findings
   Comparison` section to the markdown report
4. Present comparison summary to the user

**Status (after):** `Cross-report: <R> recurring, <N> new, <M> missed` or
`First dispatch audit for this module`

## Command Completion Criteria

The command is **NOT complete** until all of the following are true:

1. The markdown report exists at `extracted_code/<module>/reports/dispatch_audit_<timestamp>.md`
2. The `.findings.json` companion exists at the same path with `.findings.json` replacing `.md`
3. Phase 6 has been executed: either a `## Previous Findings Comparison`
   section was appended to the report, or the user was told "First dispatch
   audit for this module"

Do NOT consider the audit complete after Phase 4 (skeptic verification).
Phases 5 and 6 are mandatory -- even when there are zero findings.

4. The scratchpad Status is set to `DONE` (triggers stop hook cleanup).

## Output

- **Chat**: Executive summary, ranked findings with exploitation details,
  coverage stats, recommended next steps
- **Disk**: Report at `extracted_code/<module>/reports/dispatch_audit_<YYYYMMDD_HHMM>.md`
- **Disk**: Companion at `extracted_code/<module>/reports/dispatch_audit_<YYYYMMDD_HHMM>.findings.json`
- **Workspace**: Full pipeline artifacts at `<run_dir>/`

## Error Handling

| Failure | Recovery |
|---------|----------|
| Module not found | List available modules with `find_module_db.py --list` |
| No dispatch tables found | Report "Module has no internal dispatch tables", suggest `/triage <module>` for alternative analysis |
| Table scanner stalls | Resume once; if still stuck, skip table and note in report |
| Skeptic timeout | Mark finding as "UNVERIFIED", include in report with caveat |
| Cross-module DB missing | Note reduced coverage, continue with available data |
| No previous report for comparison | State "First dispatch audit for this module", skip comparison |
| Co-indexed table in different module | Note cross-module dependency, analyze accessible tables only |

## Degradation Paths

| Missing Data | Impact | Mitigation |
|-------------|--------|------------|
| Dispatch table discovery finds zero tables | Cannot proceed | Report early, suggest `/triage` or `/scan` |
| Module profile absent | No scale/API profile context | Threat model built from DB data only |
| No decompiled code for handler | Cannot analyze that slot | Note gap, use assembly if available |
| Tracking DB absent | No cross-module resolution for external dispatchers | Single-module analysis only |
| No entry points discovered | Cannot assess external reachability | Treat all dispatchers as potentially reachable |
| Co-indexed table partner not in workspace | Cannot verify parallel array integrity | Note in report, analyze available table only |

## Rules to read

Before the operational phases, review these workspace rules:

- `.claude/rules/ai-scanner-orchestration.md`
- `.claude/rules/workspace-pattern.md`
