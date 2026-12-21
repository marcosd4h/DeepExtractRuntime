# /winrt-audit

## Overview

AI-driven security audit of WinRT interface implementations: discovers all WinRT
server methods, groups them by trust boundary (critical / high / medium / low from
`map_winrt_surface.py`), and launches joined foreground LLM agents per group to find
logical exploitation opportunities -- trust-level bypass, capability bypass,
broker escape, activation filter gaps, and privilege escalation through WinRT
activation.

Uses the 6-stage AI scanner pipeline with group-parallel adversarial prompting
and independent skeptic verification. Produces a ranked findings report with
structured `.findings.json` companion.

Usage:

- `/winrt-audit <module>` -- audit all WinRT methods in the module
- `/winrt-audit <module> <function>` -- audit a specific WinRT method
- `/winrt-audit <module> --depth 5` -- override callgraph depth (default: 4)
- `/winrt-audit <module> --group critical` -- audit only methods at a specific trust boundary
- `/winrt-audit <module> --with-memory` -- run parallel memory corruption scanning alongside logic audit

## IMPORTANT: Execution Model

This command executes immediately. Run the full pipeline and deliver the
completed report without pausing for confirmation. Use the workspace handoff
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

Keep the user informed at every phase boundary. Output a plain-text status
message **before** each phase starts and **after** it completes. Messages
are 1-2 lines summarizing what is happening and what the phase produced.
Do NOT suppress status messages to "save time."

| Phase     | Before Message                                                                        | After Message                                                                                       |
| --------- | ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| Phase 0   | `Building WinRT threat model for <module>...`                                         | Server count, method count, trust boundary distribution, security finding count                     |
| Phase 1   | `Preparing per-group callgraphs (depth <N>)...`                                       | Group count, total nodes, MUST_READ count per group                                                 |
| Phase 2   | `Running triage assessment for <G> trust-boundary groups...`                          | High/medium/low priority counts                                                                     |
| Phase 2.5 | `Checking global flag lifecycle for flag-conditional methods...`                      | `Flag check: <N> flag-gated methods annotated (always_set=<T>, not_set=<F>)` or `No flag-conditional methods found` |
| Phase 3   | `Launching <L> WinRT auditor scanner(s) as joined foreground subagents (self-driving, max depth <N>)...` | Finding count, false lead count, depth reached, functions analyzed                                  |
| Phase 4   | `Verifying <F> findings with independent skeptic...`                                  | TRUE_POSITIVE / FALSE_POSITIVE counts                                                               |
| Phase 5   | `Writing final WinRT audit report...`                                                 | Report path + companion path                                                                        |
| Phase 6   | `Checking for previous WinRT audit reports...`                                        | Cross-report summary or "First WinRT audit for this module"                                         |

## Execution Context

> **IMPORTANT**: Script invocations like `python .claude/skills/.../script.py`
> run from the workspace root. The scripts manage their own path setup.

## Step 0: Preflight Validation

Validate arguments using `helpers.command_validation.validate_command_args("winrt-audit", {...})`.
If validation fails, report the errors to the user and stop. On success, use
`result.resolved["db_path"]` for all subsequent skill script calls.

Create workspace run directory:
`.claude/workspace/<module>_winrt_audit_<YYYYMMDD>T<HHMMSS>/`

## Subagent Compliance Checklist (MANDATORY)

Before proceeding with the pipeline, verify compliance at each subagent phase.
Violations invalidate the scan.

- [ ] Phase 2: Triage subagent launched via Task tool (NOT performed inline)
- [ ] Phase 2: Triage results written to `<run_dir>/triage/results.json`
- [ ] Phase 2: Manifest updated (`<run_dir>/manifest.json`) with triage step status
- [ ] Phase 3: One `winrt-auditor` subagent launched per trust-boundary group via Task tool
- [ ] Phase 3: Scanner subagents are NOT readonly (they need Shell for code reads)
- [ ] Phase 3: Scanner receives threat model + callgraph + preloaded code + db_path + reference paths + max_depth
- [ ] Phase 3: Each scanner group's results persisted to `<run_dir>/scanner_<group>/results.json` and recorded in `<run_dir>/manifest.json`
- [ ] Phase 4: Separate `security-auditor` subagent launched per finding (NOT the scanner)
- [ ] Phase 4: Skeptic receives finding JSON + MUST_READ sub-callgraph + extract_function_data template + reference paths
- [ ] Phase 4: Each skeptic verdict persisted to `<run_dir>/skeptic_<finding>/results.json` and recorded in `<run_dir>/manifest.json`
- [ ] Phase 5: Workspace barrier passed before report writing

## Grind Loop Integration

This command uses the grind loop to ensure 100% handler coverage across
re-invocations when large modules exhaust the coordinator's context budget
in a single pass.

### Scratchpad Creation (after Phase 1)

After Phase 1 completes and group structure + batch splits are known, write
the session-scoped scratchpad at `.claude/hooks/scratchpads/{session_id}.md`:

```markdown
# Task: WinRT audit <module> (<N> methods, <G> groups)

## Items
- [x] Phase 0-2: Threat model + context + triage
- [ ] Phase 3: scanner <trust_boundary_group_1> (<M> methods)
- [ ] Phase 3: scanner <trust_boundary_group_2> (<M> methods)
...one item per trust-boundary group or sub-batch...
- [ ] Phase 3.5: Coverage verification
- [ ] Phase 4-4.5: Skeptic verification
- [ ] Phase 5-6: Report + comparison

## Status
IN_PROGRESS
```

Phase 0-2 is pre-checked because those phases must complete before the
scratchpad can be created (group names come from Phase 1 output).

### Checkpoint Protocol

- After each Phase 3 group scanner completes and results are written to
  `<run_dir>/scanner_<group>/results.json`, **check off** that group item.
- After Phase 3.5 consolidation passes (or max_gap_rounds exhausted),
  check off "Coverage verification".
- After Phase 4-4.5 skeptic verification completes, check off
  "Skeptic verification".
- After Phase 5-6 report + comparison completes, check off
  "Report + comparison" and **set Status to DONE**.

### Resume Protocol (on re-invocation)

When the agent is re-invoked by the stop hook:

1. Read the workspace run dir path from
   `.claude/workspace/<module>_winrt_audit_latest.txt`.
2. Read `<run_dir>/manifest.json` to identify completed workspace steps.
3. Read the scratchpad to find the first unchecked item.
4. For completed scanner groups: read their `results.json` files only if
   needed for downstream phases (consolidation, skeptic).
5. Resume from the first unchecked item -- do NOT re-run threat model,
   context, triage, or already-completed scanner groups.

## Steps

### Phase 0 -- WinRT Threat Model

**Status (before):** `Building WinRT threat model for <module>...`

```bash
python .claude/skills/winrt-security-audit/scripts/build_winrt_threat_model.py \
    <db_path> --json \
    --workspace-dir <run_dir> --workspace-step threat_model
```

Resolves WinRT servers via the WinRT index, enumerates interface methods,
performs per-method depth-4 security analysis, and groups methods by trust
boundary (critical / high / medium / low) from `map_winrt_surface.py` scoring
(trust level, activation type, capability enforcement, broker forwarding,
reachable dangerous ops).

**Status (after):** `WinRT threat model: <S> servers, <M> methods across <I> interfaces, <G> trust-boundary groups, <J> security findings`

If security callback/init decode produced no results, add a note: "Security
policy decode incomplete -- scanner must independently decode callbacks by
reading their code."

Read `<run_dir>/threat_model/summary.json` for compact stats. Keep the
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

**Note:** A phase is only stale if a preceding phase's `updated_at` timestamp
is newer.  Timestamp-ordering only, not age-based.

### Phase 1 -- Context Preparation (Per-Group Callgraphs)

**Status (before):** `Preparing per-group callgraph context (depth <N>)...`

```bash
python .claude/skills/winrt-security-audit/scripts/prepare_winrt_audit_context.py \
    <db_path> --depth <N> --with-code --json \
    --threat-model-path <run_dir>/threat_model/results.json \
    --workspace-dir <run_dir> --workspace-step context
```

Reads threat model groups from Phase 0, builds a callgraph rooted at each
group's methods (up to `--depth`), classifies nodes as MUST_READ / MAY_READ /
SKIP, preloads depth 0+1 code, and outputs per-group callgraph structures with
`traversal_plan`.

**Status (after):** `Context: <G> groups, <T> total MUST_READ functions, <N> total nodes`

Read `<run_dir>/context/summary.json`. Keep the summary in coordinator context.

### Phase 2 -- Quick Triage (MANDATORY)

**Status (before):** `Running triage assessment for <G> trust-boundary groups...`

Launch a `security-auditor` subagent (via Task tool, NOT inline) with:
1. The threat model content (read `<run_dir>/threat_model/results.json`)
2. The per-group callgraph structures (read `<run_dir>/context/results.json`,
   strip `preloaded_code` to keep triage cheap)

Prompt the triage subagent:

> "For each trust-boundary group in the WinRT audit context, assign a priority
> tier: high, medium, or low.  Be conservative -- if unsure, assign high.
> ALL groups will be scanned regardless of tier; the tier determines scan
> depth and launch order, NOT inclusion/exclusion.
>
> For each group, also rank every method as priority high/medium/low
> based on its security annotations, must_analyze_worklist membership,
> reachability, and dangerous operations reachable from its callgraph.
>
> Return JSON: `{status: 'ok', triage: [{group, priority: 'high|medium|low',
> reasoning, method_priorities: [{method, priority, reasoning}],
> attacker_capability_assessment: {...}}],
> counts: {high, medium, low, total}}`
>
> **Attacker Capability Assessment** (MANDATORY for each high-priority group):
>
> For each high-priority group, enumerate what capabilities the attacker gains:
> 1. **Privileged I/O**: Do any methods pass caller-controlled data to I/O APIs without impersonation? What can the attacker read/write/create/delete at SYSTEM privilege?
> 2. **Outbound auth / NTLM coercion**: Do any methods pass caller-controlled names to network-capable APIs (OpenPrinterW, CreateFileW, NtCreateFile, NtOpenFile)? If so: assess machine account NTLM coercion risk and relay targets (LDAP on DC, ADCS ESC8, SMB, unconstrained delegation).
> 3. **Process/code execution**: Do any methods allow caller-influenced process creation, DLL loading, or code execution at SYSTEM privilege?
> 4. **Handle/token manipulation**: Do any methods return handles or tokens at elevated privilege reusable by the caller?
> 5. **State corruption**: Do any methods modify shared state (counters, registries, transport bindings) without access checks?
> 6. **Local privilege escalation**: Do BaseTrust SYSTEM methods have `has_local_identity_gate=true`? Do they perform `WTSQueryUserToken`, `DuplicateTokenEx`, or token manipulation with caller-controlled data without trust level validation? Each is a direct LPE primitive.
> 7. **Sandbox escape / trust boundary crossing**: Can AppContainer/PartialTrust callers reach BaseTrust SYSTEM methods? Check the activation filter policy and the WinRT server's access contexts for `medium_il` reachability. If SYSTEM methods are reachable from lower trust levels, this is a sandbox escape surface.
>
> Include `attacker_capability_assessment` in triage JSON. Methods with capabilities 1-3 or 6-7 are automatically HIGH priority."

**Code-Read Requirement**: The triage subagent must read decompiled code for up to 3 HIGH-priority must_analyze methods per group (using `extract_function_data.py` via Shell) before assigning the group's priority tier. This prevents low-ranking high-signal groups based on callgraph structure alone.

**Annotation Primacy Rule (MANDATORY):** The Phase 0 security annotations (`has_impersonation`, `has_access_check`, `has_revert`, `impersonation_pattern`) are computed from depth-4 callgraph analysis using IDA cross-reference ground truth. These annotations are MORE RELIABLE than manual code reading because they scan the full call subtree, not just the visible function body. When your code reading appears to contradict a Phase 0 annotation:
1. State the apparent contradiction explicitly
2. Do NOT override the annotation in your priority assessment
3. Flag the method for the scanner to investigate the discrepancy

The annotation wins unless you can cite a SPECIFIC code path where the annotated API (e.g. `CheckTrustLevel`) is conditionally unreachable.

**Code-Read Protocol:** When reading a method's decompiled code, search the ENTIRE function body for ALL APIs from these sets (not just the first N lines):
- Impersonation: `RpcImpersonateClient`, `CoImpersonateClient`, `ImpersonateNamedPipeClient`, `SetThreadToken`, `ImpersonateSelf`
- Revert: `RpcRevertToSelf`, `RpcRevertToSelfEx`, `CoRevertToSelf`, `RevertToSelf`
- Access check: `SsCheckAccess`, `AccessCheck`, `NtAccessCheckAndAuditAlarm`, `CheckTokenMembership`, `PrivilegeCheck`, `CheckTokenCapability`

If the Phase 0 annotation says `has_impersonation: True` but you cannot find the API in the visible code, the API is in a CALLEE function (depth 1+), not the handler body. Do not report "missing impersonation" -- the depth-4 analysis already traced it.

Write triage results to `<run_dir>/triage/results.json`.

**Status (after):** `Triage: <H> high, <M> medium, <L> low priority groups`

ALL groups proceed to Phase 3.  Triage determines scan order and depth,
never exclusion.  High-priority groups launch first at full depth.
Low-priority groups launch after at reduced depth (`unlikely_group_depth`,
default 3, from `config/defaults.json`).

**Protocol violation:** Excluding any group from Phase 3 scanning based on
triage priority.  Every group MUST be scanned.

### Phase 2.5 -- Global Flag Lifecycle Check (Conditional)

**Status (before):** `Checking global flag lifecycle for flag-conditional methods...`

This check is MANDATORY when ANY of the following is true:
1. The threat model's `global_access_check_flags` section is non-empty
2. A flag-gated method appears in any group (regardless of how many other
   methods share the same flag)
3. 2+ methods share the same flag-conditional access check pattern

For each flag in `global_access_check_flags`:

1. Read all write sites listed in the flag record.  For each write site, read
   the function's code via `extract_function_data.py`.
2. Trace the initialization chain from `ServiceMain` forward to determine
   whether the flag is set BEFORE `RoGetActivationFactory` / `RoActivateInstance` / `DllGetActivationFactory`.
3. Set `always_set_before_ipc_registration: true/false` in the flag record.
4. If `true`: pass `always_set_before_ipc_registration: true` as context data to the scanner. The scanner decides how to weight this information.
5. If `false` or unknown: pass `always_set_before_ipc_registration: false` as context data to the scanner. The scanner decides how to weight this information.

**Status (after):** `Flag check: <N> flag-gated methods annotated (always_set=<T>, not_set=<F>)` or `No flag-conditional methods found`

### Phase 3 -- Deep Analysis (Parallel Per-Group)

**Status (before):** `Launching WinRT auditor for <L> groups as joined foreground subagents (self-driving, max depth <N>)...`

**Pattern Selection and Injection** (MANDATORY):

Before launching scanners, the coordinator MUST:

1. Read the vulnerability patterns reference file for this IPC type via Read tool:
   `.claude/skills/winrt-security-audit/reference/winrt_vulnerability_patterns.md`
2. For each LIKELY group, match patterns to the group's threat model signals:

| Threat model signal                                | Pattern to inject                          |
| -------------------------------------------------- | ------------------------------------------ |
| `missing_impersonation_dangerous`                  | Pattern 1 (Missing Impersonation)          |
| `ntlm_coercion_risk`                               | Pattern 11 (NTLM Coercion)                 |
| `unimpersonated_process_creation`                  | Pattern 1 (process variant)                |
| `no_access_check_no_impersonation`                 | Pattern 2 (Access Check Bypass)            |
| `impersonation_without_revert`                     | Pattern 3 (Missing Revert)                 |
| `indirect_dangerous_call`                          | Pattern 11 (indirect variant)              |
| `file_io_system` hit + no impersonation            | Pattern: Unimpersonated File I/O           |
| `token_manipulation` hit + no impersonation        | Pattern: Token Manipulation                |
| `handle_duplication` hit + no impersonation        | Pattern: Handle Duplication Leak           |
| `security_descriptor_write` hit + no impersonation | Pattern: Unimpersonated SD Write           |
| `symbolic_link` hit + no impersonation             | Pattern: Symbolic Link Attack              |
| `privilege_adjustment` (any)                       | Pattern: Process-Wide Privilege Adjustment |
| `RtlValidRelativeSecurityDescriptor` in callgraph  | Pattern: Weak SD Validation                |

3. Read matched patterns from the reference file and embed them **inline** in the scanner prompt -- not as file paths. The scanner must see the vulnerable code example, data flow, exploitation primitive, and safe pattern directly in its context.

If no specific signal matches, still inject the impersonation and NTLM coercion patterns as baseline.

**Group Size Cap (MANDATORY):**

Before launching scanners, check two metrics for each group:
1. Handler method count (from threat model)
2. MUST_READ function count (from `context/results.json` traversal_plan)

Split the group if EITHER threshold is exceeded:
- `method_count > scanner_group_max_methods` (default: 20, from `config/defaults.json`)
- `must_read_count > scanner_group_max_must_read` (default: 30, from `config/defaults.json`)

When splitting: order by triage priority (HIGH first), partition into
sub-batches of ≤ `scanner_group_max_methods`, name as `<group>_batch_N`.

For ALL groups (high-priority first, low-priority at `unlikely_group_depth`),
launch a foreground `winrt-auditor` subagent via Task tool. Launch multiple groups as foreground subagents in one tool message; do not advance until all return
(multiple Task calls in a single message).

**CRITICAL: Launch exactly ONE scanner Task per group (or per sub-batch when
the group exceeds the configured cap). NEVER merge multiple groups or
sub-batches into a single Task.**

Each subagent receives:

1. **Threat model content** -- read `<run_dir>/threat_model/results.json`
2. **Group callgraph** -- the specific group's callgraph from `<run_dir>/context/results.json`
3. **Preloaded code** -- depth 0+1 MUST_READ functions from `preloaded_code`
4. **db_path** -- for on-demand code retrieval via Shell
5. **Reference material paths**:
   - `.claude/skills/winrt-security-audit/reference/winrt_vulnerability_patterns.md`
   - `.claude/skills/winrt-security-audit/reference/decompiler_pitfalls.md`
   - `.claude/skills/winrt-security-audit/reference/ipc_logic_pitfalls.md`
6. **max_depth** parameter (full depth for high/medium priority; `unlikely_group_depth` for low)
7. **Attacker Primitive Analysis + Exploitation Breadth + Parameter Impact Testing**: For every confirmed vulnerability primitive, the scanner MUST: (a) identify what capability the attacker gains, (b) enumerate exploitation scenarios across all 6 classes (local EoP, NTLM coercion, confused deputy, domain impact, info disclosure, DoS) with per-class applies/does-not-apply reasoning, (c) systematically test each caller-controlled parameter with UNC paths, path traversal, named pipes, empty/NULL, and overlength. Include `exploitation_breadth_check` and `parameter_impact_tests_complete` in finding JSON. For any method calling an I/O API (OpenPrinterW, CreateFileW, NtCreateFile) with a caller-controlled name under SYSTEM identity: explicitly ask "can this name be a UNC path? Does that trigger outbound NTLM as the machine account?"
8. **handler_delegation_map** -- from the threat model, maps each handler to the internal function(s) it delegates to and documents pre-delegation logic (access checks, parameter transforms)
9. **service_invariants** -- global service-level invariants from the threat model (flag states, initialization order, security descriptor inheritance)
10. **verified_delegations schema (MANDATORY)**: Every function classified as a "thin wrapper" or "delegation" MUST appear in `verified_delegations` with: `function`, `delegates_to`, `evidence` (code excerpt), `pre_delegation_logic` (or "none"), `access_check_in_delegate` (bool), `confirmed_by` ("decompiled_code" or "assembly"). The scanner MUST read the handler code via `extract_function_data.py` before classifying as delegation. If `pre_delegation_logic != "none"`, promote to full analysis. Functions with no access check AND no `CheckTrustLevel` / activation filter enforcement in handler or delegate MUST appear in findings or false_leads, NOT verified_delegations.
11. **false_lead schema (MANDATORY)**: Every false_lead entry MUST include a `code_excerpt` field containing a 3-5 line excerpt from the method's decompiled code, proving the scanner read the function before dismissing it. Empty or missing `code_excerpt` is treated as UNREAD by Phase 3.5.
12. **Scanner output persistence and validation (MANDATORY)**: The scanner is
    responsible for writing results to `<run_dir>/scanner_<group>/results.json`.
    After each scanner Task returns, the coordinator MUST immediately validate the
    written file before moving to Phase 3.5:

    ```python
    import json
    path = f"<run_dir>/scanner_<group>/results.json"
    with open(path) as f:
        data = json.load(f)
    all_empty = (not data.get("findings") and not data.get("false_leads")
                 and not data.get("verified_delegations"))
    if all_empty:
        raise ValueError(f"Scanner {group} wrote empty result arrays. Reconstruct from response.")
    ```

    If the result file has empty `findings/false_leads/verified_delegations` but the
    scanner's text response contains actual analysis:
    - Re-parse the response text to extract method dispositions
    - Write a corrected `results.json` with proper entries
    - Never proceed to Phase 3.5 with all-empty result arrays for a non-trivial group

    The result file schema MUST match `winrt-auditor.md` (canonical):
    - Findings use `evidence: { code_lines: [...] }` — NOT `code_evidence: "..."`
    - Coverage uses `coverage_report: { methods_in_group, methods_analyzed, ... }` — NOT `coverage: { analyzed, total }`
    - false_leads use `entry_point` or `function` for the method name field

**Escalation handling:** If a scanner returns `status: "needs_escalation"`,
resolve the request and resume the SAME instance via `Task(resume=<agent_id>)`.
Provide ONLY the requested data -- no analysis, no summaries.

**Status (after):** `Scanner complete: <F> findings across <G> groups, <FL> false leads, <N> functions analyzed`

Collect findings from all group scanners.

**Prior Findings Regression Checklist:** Before launching scanners, the
coordinator checks for prior `.findings.json` with
`helpers.report_comparison.discover_reports(f"extracted_code/{module}/reports", "winrt")`. If a prior scan exists for
the same module and scan type, include the prior `true_positive` function
names in the scanner's initial context:

> "The following functions were identified as vulnerable in a prior scan:
> [prior_tp_names]. You MUST independently re-verify each one. If you
> dismiss any as a false lead, provide specific code evidence and list all
> specialist lenses applied in `lenses_applied`."

### Phase 3.5 -- Coverage Loop (MANDATORY — blocks until 100% or explicit failure)

**Status (before):** `Verifying method coverage...`

The coverage loop guarantees that every IPC method in the threat model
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
     - all_methods = full method set from threat_model
     - covered_with_evidence = methods in findings (with evidence) ∪
       false_leads (with code_excerpt) ∪ verified_delegations (with evidence)
     - uncovered = all_methods - covered_with_evidence
     - unread = methods with record but no code evidence (also gaps)

  3. IF uncovered + unread is empty:
     → PASS. Status: "Coverage: 100% (<N>/<N> methods with code evidence)"
     → Proceed to Phase 4.

  4. IF round >= max_gap_rounds:
     → INCOMPLETE. Status: "Coverage: <covered>/<total> (<pct>%).
       UNCOVERED after <round> rounds: [list]"
     → Proceed to Phase 4 with partial coverage.
     → Report MUST include ## Uncovered Methods section.

  5. OTHERWISE (gaps remain, rounds left):
     a. Collect all items from coverage_gaps.handler_gaps + unread_gaps +
        delegation_evidence_gaps.
     b. Batch into groups of ≤ scanner_group_max_methods.
     c. Launch ONE fresh winrt-auditor Task per batch with:
        - uncovered method list as the explicit handler set
        - threat model signals + preloaded code from context/results.json
        - db_path + reference paths (including ipc_logic_pitfalls.md)
        - "Produce a findings, false_leads, or verified_delegations entry
          for EVERY method. Read each method's code via
          extract_function_data.py. No method may be silently omitted."
     d. Write to <run_dir>/coverage_gap_round_<round>/results.json
     e. round += 1
     f. GOTO LOOP
```

**Also verify per round** (non-blocking but logged):
- Exploitation completeness: findings must have `exploitation_breadth_check`
  and `parameter_impact_tests_complete`.  If missing, include in gap-scanner
  instructions.
- Finding-adjacent handlers: for each TRUE_POSITIVE, check
  `handler_delegation_map` for other handlers reaching the same vulnerable
  function.

**FORBIDDEN: Coordinator Inline Review as Coverage Gap Resolution**

The coordinator MUST NOT perform code review as a substitute for scanner Task
invocations.  The following are forbidden:
- Reading uncovered function code via Shell or Read tools in coordinator context
- Making inline "safe/unsafe" judgments about uncovered functions
- Marking functions as "thin wrappers" without scanner code evidence

Do NOT resume the original scanner (`Task(resume=...)`) for coverage gaps.
The original scanner's context is exhausted.  Fresh Tasks start with a clean
context budget focused on the gap set.

### Phase 4 -- Skeptic Verification

**Status (before):** `Verifying <F> findings with independent skeptic...`

For EACH finding, launch a SEPARATE `security-auditor` subagent with:

1. The finding JSON (complete, including `verification_subgraph`)
2. The MUST_READ sub-callgraph from `<run_dir>/context/results.json`
3. `extract_function_data.py` command template with `db_path`:
   `python .claude/skills/decompiled-code-extractor/scripts/extract_function_data.py <db_path> --function "<name>" --json`
4. Explicit permission to read any function in the DB beyond `must_read`
5. Reference material paths

Skeptic prompt:

> "You are an independent skeptic verifier for a WinRT security audit finding.
> Determine whether this finding is TRUE_POSITIVE, FALSE_POSITIVE, or
> UNRESOLVED by independently reading and analyzing the code.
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
>
> 1. TRUST LEVEL ENFORCEMENT: Is the trust level check actually missing, or
>    enforced by the activation filter? Re-read the server activation code and
>    the `ActivatableClassRegistration` to determine whether the claimed trust
>    level gap exists. Verify in both decompiled code and assembly.
> 2. ACTIVATION FILTER: Is the class actually filtered out? Check the
>    `ActivatableClassRegistration` and any per-class activation filter logic.
>    Verify that the class is genuinely activatable from the claimed caller
>    context.
> 3. CAPABILITY CHECK: Is the capability check absent or delegated to the
>    broker? Read the broker forwarding logic and capability enforcement code.
>    Determine whether the check happens at the broker level, the server level,
>    or not at all.
> 4. EXPLOITABILITY: Write the exact WinRT class name + method call sequence
>    from the claimed caller context that triggers the vulnerability. If you
>    cannot construct a concrete activation path, explain why.
> 5. TRUST BOUNDARY: Verify the WinRT class is actually activatable by the
>    caller trust level claimed (BaseTrust, PartialTrust). Check activation
>    filter implementations, WinRT index trust_level, and access_contexts.
>
> **Mandatory Post-Verdict: Missed Exploitation Classes** (regardless of TRUE/FALSE):
>
> Enumerate exploitation scenarios the scanner DID NOT mention:
>
> 1. **NTLM coercion**: Does any caller-controlled parameter reach an I/O API without impersonation? UNC path -> outbound SYSTEM/machine-account auth?
> 2. **Domain relay chain**: If coercion applies: relay to LDAP (Shadow Credentials, RBCD), ADCS ESC8, SMB, unconstrained delegation?
> 3. **Process/code execution**: SYSTEM-level process creation, DLL loading, or code injection?
> 4. **Handle reuse**: Privileged handle/token leaked for cross-method chaining?
> 5. **Information disclosure**: SYSTEM-only files/registry/network state readable?
> 6. **Denial of service**: Resource destruction, transport deregistration, counter corruption?
> 7. **Cross-method chaining**: Can this primitive chain with OTHER interface methods to amplify impact?
>
> Include `additional_exploitation_scenarios` array in response JSON.
>
> 6. SEVERITY CALIBRATION: Evaluate all 6 factors from the WinRT Trust-Level
>    Bypass Severity Guidelines in `winrt_vulnerability_patterns.md`.  Cite each
>    factor evaluated, `trust_level` and `activation_type` from the WinRT index,
>    and how each factor influenced your tier.  If overriding the guideline
>    example, provide specific technical justification.
>
> 7. CALLER IDENTITY: If activation filter functions are preloaded in the
>    context, read their outbound_xrefs to verify what trust-level and
>    capability checks they perform (CheckTrustLevel,
>    CheckTokenCapability, CheckTokenMembership).  Compare with the
>    scanner's trust boundary assessment.
>
> CONSIDER YOU MAY BE WRONG. FULLY TEST ALL OTHER POSSIBILITIES.
> Use at least 2 independent methods: (1) decompiled code, (2) assembly."

The skeptic must independently read the code for each criterion -- verdicts
based solely on the scanner's excerpts are insufficient.

**Status (after):** `Skeptic: <TP> TRUE_POSITIVE, <FP> FALSE_POSITIVE`

### Phase 4.5 -- Dismissal Verification (Conditional)

**Status (before):** `Checking dismissed items for verification...`

Launch dismissal skeptics ONLY if any of these criteria are met:

1. A method from `must_analyze_worklist` was dismissed as a false lead
2. A method was `true_positive` in a prior scan but dismissed in the current scan
3. A `false_leads[]` entry has `lenses_applied` with fewer entries than the
   expected specialist count for this IPC type (RPC: 4, COM: 4, WinRT: 4)
4. A `false_leads[]` entry requires verification under the Structured Input
   Validation pattern if ANY signal is true: (A) function name contains
   "Check"/"Validate"/"Verify"/"Parse" excluding utility patterns in
   `config/defaults.json` `input_validation_name_exclusions`, (B) function
   appears in `must_analyze_worklist` with a `certificate`/`security_descriptor`/
   `structured_input`/`token_validation` signal category, (C) function's
   `simple_outbound_xrefs` include validation APIs (`CertVerifyCertificateChainPolicy`,
   `CertGetCertificateChain`, `CryptVerifySignature`, `CheckTokenCapability`,
   `RtlValidRelativeSecurityDescriptor`, `SafeArrayAccessData`, `IBufferByteAccess`) — AND
   `lenses_applied` does not include a data/input validation lens

For each qualifying dismissal, launch a `security-auditor` subagent:

> "The scanner dismissed [method] as a false lead: '[dismissal_reason]'.
> Lenses applied: [lenses_applied]. Independently verify whether the
> dismissal is correct. Check ALL vulnerability classes for this IPC type,
> not just the ones the scanner evaluated."

**Status (after):** `Dismissal check: <N> dismissals verified, <R> reversed to findings`

If any dismissal is reversed, add the reversed item to findings before Phase 5.

## Report and Comparison Checklist (MANDATORY)

Before considering the command complete, verify the following. Violations
invalidate the scan.

- [ ] Phase 5a: Markdown report written to
      `extracted_code/<module>/reports/winrt_audit_<YYYYMMDD_HHMM>.md`
- [ ] Phase 5b: Companion `.findings.json` written alongside the report
      (same stem, `.findings.json` extension)
- [ ] Phase 6: Cross-report comparison executed -- either (a)
      `## Previous Findings Comparison` appended to report and comparison
      summary presented to the user, or (b) "First WinRT audit for this module"
      stated explicitly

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

**Status (before):** `Writing final WinRT audit report...`

Write markdown report to `extracted_code/<module>/reports/winrt_audit_<YYYYMMDD_HHMM>.md`.

Report structure:

1. **Executive Summary** -- module, server count, interface count, method count,
   finding count, overall severity
2. **WinRT Server Overview** -- per-server: WinRT class name, trust level,
   activation type, capability requirements, broker forwarding, threading model
3. **Trust-Boundary Group Analysis** -- per-group: trust boundary, methods, findings,
   clean methods, key security annotations
4. **Findings (Ranked)** -- each finding with severity, call chain, WinRT activation
   path, evidence, exploitation, remediation
5. **False Leads** -- dismissed hypotheses with reasoning
6. **Coverage Summary** -- methods analyzed, MUST_READ coverage, depth reached,
   servers covered vs total
7. **Provenance** -- workspace path, DB path, WinRT index version, timestamp

### Phase 5 Companion JSON

Write `.findings.json` companion alongside the report:

```json
{
  "scan_type": "winrt_audit",
  "module": "<module>",
  "timestamp": "<ISO-8601>",
  "db_path": "<db_path>",
  "winrt_servers": [
    {
      "class_name": "<ClassName>",
      "trust_level": "<level>",
      "activation_type": "<type>",
      "capabilities": ["<cap>"],
      "interfaces": ["<IID>"]
    }
  ],
  "trust_boundary_groups": {
    "critical": { "method_count": 0, "finding_count": 0 },
    "high": { "method_count": 0, "finding_count": 0 },
    "medium": { "method_count": 0, "finding_count": 0 },
    "low": { "method_count": 0, "finding_count": 0 }
  },
  "true_positives": [
    {
      "id": "<id>",
      "severity": "critical|high|medium|low",
      "title": "<short>",
      "class_name": "<ClassName>",
      "interface": "<name>",
      "method": "<name>",
      "vulnerability_class": "<class>",
      "call_chain": ["..."],
      "activation_path": "<ClassName+interface+method>",
      "skeptic_verdict": "TRUE_POSITIVE",
      "evidence_summary": "<1-2 sentences>"
    }
  ],
  "false_positives": [],
  "false_leads": [],
  "coverage_summary": {
    "servers_analyzed": 0,
    "servers_total": 0,
    "methods_analyzed": 0,
    "methods_total": 0,
    "must_read_coverage_pct": 0.0,
    "max_depth_reached": 0
  },
  "provenance": {
    "workspace_dir": "<run_dir>",
    "db_path": "<db_path>",
    "winrt_index_version": "<version>",
    "timestamp": "<ISO-8601>"
  }
}
```

### Phase 6 -- Cross-Report Comparison

**Status (before):** `Checking for previous WinRT audit reports...`

1. Use `helpers.report_comparison.discover_reports(f"extracted_code/{module}/reports", "winrt")` to find previous
   `.findings.json` files with `scan_type: "winrt_audit"` for the same module
2. If no previous report exists: state "First WinRT audit for this module"
3. Otherwise: load the most recent previous companion, run
   `compare_findings(current, previous)`, append `## Previous Findings
Comparison` section to the markdown report
4. Present comparison summary to the user

**Status (after):** `Cross-report: <R> recurring, <N> new, <M> missed` or
`First WinRT audit for this module`

## Command Completion Criteria

The command is **NOT complete** until all of the following are true:

1. The markdown report exists at `extracted_code/<module>/reports/winrt_audit_<timestamp>.md`
2. The `.findings.json` companion exists at the same path with `.findings.json` replacing `.md`
3. Phase 6 has been executed: either a `## Previous Findings Comparison`
   section was appended to the report, or the user was told "First WinRT audit
   for this module"

Do NOT consider the audit complete after Phase 4 (skeptic verification).
Phases 5 and 6 are mandatory -- even when there are zero findings.

4. The scratchpad Status is set to `DONE` (triggers stop hook cleanup).

## Output

- **Chat**: Executive summary, ranked findings with WinRT activation details,
  coverage stats, recommended next steps
- **Disk**: Report at `extracted_code/<module>/reports/winrt_audit_<YYYYMMDD_HHMM>.md`
- **Disk**: Companion at `extracted_code/<module>/reports/winrt_audit_<YYYYMMDD_HHMM>.findings.json`
- **Workspace**: Full pipeline artifacts at `<run_dir>/`

## Error Handling

| Failure                           | Recovery                                                                                              |
| --------------------------------- | ----------------------------------------------------------------------------------------------------- |
| Module not found                  | List available modules with `find_module_db.py --list`                                                |
| No WinRT servers found            | Report "Module has no WinRT server registrations", suggest `/winrt <module>` to check                 |
| No WinRT methods resolved         | Report "WinRT servers found but no methods could be enumerated", suggest `enumerate_winrt_methods.py` |
| Group scanner stalls              | Resume once; if still stuck, skip group and note in report                                            |
| Skeptic timeout                   | Mark finding as "UNVERIFIED", include in report with caveat                                           |
| Cross-module DB missing           | Skip cross-module callgraph resolution, note in report                                                |
| No previous report for comparison | Phase 6 states "First WinRT audit for this module"                                                    |

## Degradation Paths

| Missing Data                  | Impact                                         | Mitigation                                           |
| ----------------------------- | ---------------------------------------------- | ---------------------------------------------------- |
| WinRT index not populated     | Cannot get class name/trust level/capabilities | Audit proceeds with method entry points from DB only |
| Module profile absent         | No scale/API profile                           | Threat model built from DB data and WinRT index only |
| No decompiled code for method | Cannot analyze method                          | Note gap, use assembly if available                  |
| Tracking DB absent            | No cross-module resolution                     | Single-module analysis only                          |

## Performance

Expect 5-15 minutes for a typical WinRT module (2-4 servers, 20-60 methods).
Modules with many servers or deep callgraphs may take longer. Group-parallel
scanning reduces wall time proportionally to the number of trust-boundary groups.

## Memory Corruption Parallel Track (conditional -- only with `--with-memory`)

When `--with-memory` is specified, run these phases as one-subagent-per-work-unit foreground subagents alongside the logic audit, with scratchpad checkpoints and a workspace barrier before downstream phases.
The logic path (Phases 0-6 above) is completely unchanged.

### Phase 0b -- Memory Threat Model

**Status (before):** `Building memory threat model for <module>...`

```bash
python .claude/skills/ai-memory-corruption-scanner/scripts/build_threat_model.py \
    <db_path> --json \
    --workspace-dir <run_dir> --workspace-step mem_threat_model
```

### Phase 1b -- Memory Callgraph from IPC Handlers

Prepare memory-corruption callgraph context for the module entry points (or per high-priority handler with `--function <handler_name>`):

```bash
python .claude/skills/ai-memory-corruption-scanner/scripts/prepare_context.py \
    <db_path> --entry-points \
    --depth 5 --with-code --json \
    --workspace-dir <run_dir> --workspace-step mem_context
```

### Phase 3b -- Memory Scanner

Launch a single `memory-corruption-scanner` subagent with:

1. Memory threat model from `<run_dir>/mem_threat_model/results.json`
2. IPC-handler-rooted callgraph from `<run_dir>/mem_context/results.json`
3. Preloaded code for depth 0+1
4. `db_path` for self-driving code reads
5. Reference paths: `.claude/skills/ai-memory-corruption-scanner/reference/vulnerability_patterns.md` and `decompiler_pitfalls.md`
6. `max_depth` parameter

Scanner writes to `<run_dir>/mem_findings/results.json`.

### Phase 4b -- Memory Skeptic

For each memory finding, launch a separate `security-auditor` subagent.
Persist each skeptic verdict to `<run_dir>/mem_skeptic/results.json` and update `<run_dir>/manifest.json`.

### Phase 5 Update -- Merged Report

When `--with-memory` was used, Phase 5 merges:

- Logic findings (from Phase 4)
- Memory findings (from Phase 4b)
- Cross-pipeline correlation: flag functions appearing in both
- `.findings.json` companion includes `"pipeline": "logic"` or `"pipeline": "memory"` per finding

## Rules to read

Before the operational phases, review these workspace rules:

- `.claude/rules/ai-scanner-orchestration.md`
- `.claude/rules/workspace-pattern.md`
