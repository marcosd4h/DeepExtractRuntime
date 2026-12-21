# RPC Security Audit

## Overview

AI-driven security audit of RPC interface implementations: discovers all RPC
handler methods, groups them by authentication/authorization level, and
launches joined foreground LLM agents per group to find logical exploitation
opportunities -- missing impersonation, access check bypass, NTLM coercion,
confused deputy, and privilege leaks.

Uses the 6-stage AI scanner pipeline with adversarial prompting and
independent skeptic verification.  Produces a ranked findings report with
structured `.findings.json` companion.

Usage:

- `/rpc-audit <module>` -- audit all RPC methods in the module
- `/rpc-audit <module> <function>` -- audit a specific RPC method
- `/rpc-audit <module> --depth 5` -- override callgraph depth (default: 4)
- `/rpc-audit <module> --group any_authenticated` -- audit only methods at a specific auth level
- `/rpc-audit <module> --with-memory` -- run parallel memory corruption scanning alongside logic audit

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

Validate arguments using `helpers.command_validation.validate_command_args("rpc-audit", {...})`.
If validation fails, report the errors to the user and stop.  On success, use
`result.resolved["db_path"]` for all subsequent skill script calls.

Create workspace run directory:
`.claude/workspace/<module>_rpc_audit_<YYYYMMDD>T<HHMMSS>/`

## Subagent Compliance Checklist (MANDATORY)

Before proceeding with the pipeline, verify compliance at each subagent phase.
Violations invalidate the scan.

- [ ] Phase 2: Triage subagent launched via Task tool (NOT performed inline)
- [ ] Phase 2: Triage results written to `<run_dir>/triage/results.json`
- [ ] Phase 2: Manifest updated (`<run_dir>/manifest.json`) with triage step status
- [ ] Phase 3: One `rpc-auditor` subagent launched per auth-level group via Task tool
- [ ] Phase 3: Scanner subagents are NOT readonly (they need Shell for code reads)
- [ ] Phase 3: Scanner receives threat model + callgraph + preloaded code + db_path + reference paths
- [ ] Phase 3: Each scanner group's results persisted to `<run_dir>/scanner_<group>/results.json` and recorded in `<run_dir>/manifest.json`
- [ ] Phase 4: Separate `security-auditor` subagent launched per finding (NOT the scanner)
- [ ] Phase 4: Skeptic receives finding JSON + MUST_READ sub-callgraph + db_path + reference paths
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
# Task: RPC audit <module> (<N> methods, <G> groups)

## Items
- [x] Phase 0-2: Threat model + context + triage
- [ ] Phase 3: scanner <group_or_batch_1> (<M> methods)
- [ ] Phase 3: scanner <group_or_batch_2> (<M> methods)
...one item per group or sub-batch...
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
   `.claude/workspace/<module>_rpc_audit_latest.txt`.
2. Read `<run_dir>/manifest.json` to identify completed workspace steps.
3. Read the scratchpad to find the first unchecked item.
4. For completed scanner groups: read their `results.json` files only if
   needed for downstream phases (consolidation, skeptic).
5. Resume from the first unchecked item -- do NOT re-run threat model,
   context, triage, or already-completed scanner groups.

## Steps

### Phase 0 -- RPC Threat Model

**Status (before):** `Building RPC threat model for <module>...`

```bash
python .claude/skills/rpc-security-audit/scripts/build_rpc_threat_model.py \
    <db_path> --json \
    --workspace-dir <run_dir> --workspace-step threat_model
```

**Status (after):** `RPC threat model: <N> methods across <M> interfaces, <K> auth-level groups, <J> methods missing impersonation`

If security callback/init decode produced no results, add a note: "Security
policy decode incomplete -- scanner must independently decode callbacks by
reading their code."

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

**Note:** A phase is only stale if a preceding phase's `updated_at` timestamp
is newer.  Timestamp-ordering only, not age-based.

### Phase 1 -- Context Preparation (Per-Group Callgraphs)

**Status (before):** `Preparing per-group callgraph context (depth <N>)...`

```bash
python .claude/skills/rpc-security-audit/scripts/prepare_rpc_audit_context.py \
    <db_path> --depth <N> --with-code --json \
    --threat-model-path <run_dir>/threat_model/results.json \
    --workspace-dir <run_dir> --workspace-step context
```

**Status (after):** `Context: <G> groups, <T> total MUST_READ functions, <N> total nodes`

Read `<run_dir>/context/summary.json`.  Keep the summary in coordinator context.

### Phase 2 -- Quick Triage (MANDATORY)

**Status (before):** `Running triage assessment for <G> auth-level groups...`

Launch a `security-auditor` subagent (via Task tool, NOT inline) with:
1. The threat model content (read `<run_dir>/threat_model/results.json`)
2. The per-group callgraph structures (read `<run_dir>/context/results.json`,
   strip `preloaded_code` to keep triage cheap)

Prompt the triage subagent:

> "For each auth-level group in the RPC audit context, assign a priority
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
> **Attacker Capability Assessment** (MANDATORY for each LIKELY group):
>
> For each LIKELY group, enumerate what capabilities the attacker gains:
> 1. **Privileged I/O**: Do any methods pass caller-controlled data to I/O APIs without impersonation? What can the attacker read/write/create/delete at SYSTEM privilege?
> 2. **Outbound auth / NTLM coercion**: Do any methods pass caller-controlled names to network-capable APIs (OpenPrinterW, CreateFileW, NtCreateFile, NtOpenFile)? If so: assess machine account NTLM coercion risk and relay targets (LDAP on DC, ADCS ESC8, SMB, unconstrained delegation).
> 3. **Process/code execution**: Do any methods allow caller-influenced process creation, DLL loading, or code execution at SYSTEM privilege?
> 4. **Handle/token manipulation**: Do any methods return handles or tokens at elevated privilege reusable by the caller?
> 5. **State corruption**: Do any methods modify shared state (counters, registries, transport bindings) without access checks?
>
> 6. **Local privilege escalation**: Do methods have `has_local_identity_gate=true` in security annotations? These are reachable by any local COM-initialized process (Medium-IL+). Does SYSTEM perform `WTSQueryUserToken`, `DuplicateTokenEx`, `OpenProcessToken`, `CreateProcessAsUserW`, or `CreateProcessWithTokenW` with caller-controlled session ID or PID without verifying the caller is authorized for that target? Each is a direct LPE token-elevation primitive.
> 7. **Sandbox escape / IL boundary crossing**: Does `endpoint_security_descriptors` show `low_il_accessible=true` or `appcontainer_accessible=true` for the interface hosting these methods? If so, sandboxed (Low-IL / AppContainer) callers can reach the handler. Check if those methods perform SYSTEM-privilege file/registry/process operations.
>
> Include `attacker_capability_assessment` in triage JSON. Methods with capabilities 1-3 or 6-7 are automatically HIGH priority."

**Code-Read Requirement**: The triage subagent must read decompiled code for up to 3 HIGH-priority must_analyze methods per group (using `extract_function_data.py` via Shell) before assigning the group's priority tier. This prevents low-ranking high-signal groups based on callgraph structure alone.

**Annotation Primacy Rule (MANDATORY):** The Phase 0 security annotations (`has_impersonation`, `has_access_check`, `has_revert`, `impersonation_pattern`) are computed from depth-4 callgraph analysis using IDA cross-reference ground truth. These annotations are MORE RELIABLE than manual code reading because they scan the full call subtree, not just the visible function body. When your code reading appears to contradict a Phase 0 annotation:
1. State the apparent contradiction explicitly
2. Do NOT override the annotation in your priority assessment
3. Flag the method for the scanner to investigate the discrepancy

The annotation wins unless you can cite a SPECIFIC code path where the annotated API (e.g. `RpcImpersonateClient`) is conditionally unreachable.

**Code-Read Protocol:** When reading a method's decompiled code, search the ENTIRE function body for ALL APIs from these sets (not just the first N lines):
- Impersonation: `RpcImpersonateClient`, `CoImpersonateClient`, `ImpersonateNamedPipeClient`, `SetThreadToken`, `ImpersonateSelf`
- Revert: `RpcRevertToSelf`, `RpcRevertToSelfEx`, `CoRevertToSelf`, `RevertToSelf`
- Access check: `SsCheckAccess`, `AccessCheck`, `NtAccessCheckAndAuditAlarm`, `CheckTokenMembership`, `PrivilegeCheck`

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
   whether the flag is set BEFORE `RpcServerUseProtseqEpW` / `RpcServerRegisterIfEx`.
3. Set `always_set_before_ipc_registration: true/false` in the flag record.
4. If `true`: pass `always_set_before_ipc_registration: true` as context data to the scanner. The scanner reads this and decides whether the flag bypass path is runtime-reachable. Do NOT automatically downgrade method priority.
5. If `false` or unknown: pass `always_set_before_ipc_registration: false` as context data. The scanner must read the initialization code to determine if the bypass is reachable.

**Status (after):** `Flag check: <N> methods downgraded / <M> methods escalated` or `No flag-conditional methods found`

### Phase 3 -- Deep Analysis (Parallel Per-Group)

**Status (before):** `Launching RPC auditor for <L> groups as joined foreground subagents (self-driving, max depth <N>)...`

**Pattern Selection and Injection** (MANDATORY):

Before launching scanners, the coordinator MUST:

1. Read the vulnerability patterns reference file for this IPC type via Read tool:
   `.claude/skills/rpc-security-audit/reference/rpc_vulnerability_patterns.md`
2. For each LIKELY group, match patterns to the group's threat model signals:

| Threat model signal | Pattern to inject |
|---------------------|---------------------|
| `missing_impersonation_dangerous` | Pattern 1 (Missing Impersonation) |
| `ntlm_coercion_risk` | Pattern 5 (NTLM Coercion) |
| `unimpersonated_process_creation` | Pattern 1 (process variant) |
| `no_access_check_no_impersonation` | Pattern 2 (Access Check Bypass) |
| `impersonation_without_revert` | Pattern 3 (Missing Revert) |
| `indirect_dangerous_call` | Pattern 5 (indirect variant) |
| `file_io_system` hit + no impersonation | Pattern: Unimpersonated File I/O |
| `token_manipulation` hit + no impersonation | Pattern: Token Manipulation |
| `handle_duplication` hit + no impersonation | Pattern: Handle Duplication Leak |
| `security_descriptor_write` hit + no impersonation | Pattern: Unimpersonated SD Write |
| `symbolic_link` hit + no impersonation | Pattern: Symbolic Link Attack |
| `privilege_adjustment` (any) | Pattern: Process-Wide Privilege Adjustment |
| `RtlValidRelativeSecurityDescriptor` in callgraph | Pattern: Weak SD Validation |
| `uses_call_attributes` in callback policy | Pattern 16 (Call Attributes Identity Bypass) |
| `has_local_identity_gate` + `session_token_retrieval`  | Pattern 18 (LPE Session Token Retrieval) |
| `has_local_identity_gate` + `handle_duplication`       | Pattern 12 local variant (Handle EoP via local caller) |
| `has_local_identity_gate` + `token_manipulation`       | Pattern 12 local variant (Token EoP via local caller) |
| `has_local_identity_gate` + `security_descriptor_write` | Pattern 13 local variant (SD Write via local caller) |
| `endpoint_security.low_il_accessible` + dangerous ops  | Pattern 19 (SBX ALPC Endpoint) |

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
launch a foreground `rpc-auditor` subagent via Task tool. Launch multiple groups as foreground subagents in one tool message; do not advance until all return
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
   - `.claude/skills/rpc-security-audit/reference/rpc_vulnerability_patterns.md`
   - `.claude/skills/rpc-security-audit/reference/decompiler_pitfalls.md`
   - `.claude/skills/rpc-security-audit/reference/ipc_logic_pitfalls.md`
6. **max_depth** parameter (full depth for high/medium priority; `unlikely_group_depth` for low)
7. **Attacker Primitive Analysis + Exploitation Breadth + Parameter Impact Testing**: For every confirmed vulnerability primitive, the scanner MUST: (a) identify what capability the attacker gains, (b) enumerate exploitation scenarios across all 6 classes (local EoP, NTLM coercion, confused deputy, domain impact, info disclosure, DoS) with per-class applies/does-not-apply reasoning, (c) systematically test each caller-controlled parameter with UNC paths, path traversal, named pipes, empty/NULL, and overlength. Include `exploitation_breadth_check` and `parameter_impact_tests_complete` in finding JSON. For any method calling an I/O API (OpenPrinterW, CreateFileW, NtCreateFile) with a caller-controlled name under SYSTEM identity: explicitly ask "can this name be a UNC path? Does that trigger outbound NTLM as the machine account?"
8. **handler_delegation_map** -- from the threat model, maps each handler to the internal function(s) it delegates to and documents pre-delegation logic (access checks, parameter transforms)
9. **service_invariants** -- global service-level invariants from the threat model (flag states, initialization order, security descriptor inheritance)
10. **verified_delegations schema (MANDATORY)**: Every function classified as a "thin wrapper" or "delegation" MUST appear in `verified_delegations` with: `function`, `delegates_to`, `evidence` (code excerpt), `pre_delegation_logic` (or "none"), `access_check_in_delegate` (bool), `confirmed_by` ("decompiled_code" or "assembly"). The scanner MUST read the handler code via `extract_function_data.py` before classifying as delegation. If `pre_delegation_logic != "none"`, promote to full analysis. Functions with no access check AND no `RpcImpersonateClient` in handler or delegate MUST appear in findings or false_leads, NOT verified_delegations.
11. **false_lead schema (MANDATORY)**: Every false_lead entry MUST include a `code_excerpt` field containing a 3-5 line excerpt from the method's decompiled code, proving the scanner read the function before dismissing it. Empty or missing `code_excerpt` is treated as UNREAD by Phase 3.5.
12. **caller_identity_requirement** -- from the threat model, the `caller_identity_requirement` field for each callback. When the field shows `may_be_opnum_conditional: true`, the scanner MUST read the callback code and determine which opnums are exempt from the caller identity enforcement.  Security callback code is preloaded in the context under `module::CallbackName` keys.
13. **Scanner output persistence and validation (MANDATORY)**: The scanner is
    responsible for writing results to `<run_dir>/scanner_<group>/results.json`.
    After each scanner Task returns, the coordinator MUST immediately validate the
    written file before moving to Phase 3.5:

    ```python
    import json, os
    path = f"<run_dir>/scanner_<group>/results.json"
    with open(path) as f:
        data = json.load(f)
    # Validation checks:
    assert data.get("status") == "ok"
    all_empty = (not data.get("findings") and not data.get("false_leads")
                 and not data.get("verified_delegations"))
    if all_empty:
        # The scanner wrote a stub — the actual analysis is in its text response.
        # Parse the response text and reconstruct the JSON.
        raise ValueError(f"Scanner {group} wrote empty result arrays. Reconstruct from response.")
    ```

    If the result file has empty `findings/false_leads/verified_delegations` but the
    scanner's text response contains actual analysis:
    - Re-parse the response text to extract the method dispositions
    - Write a corrected `results.json` with proper entries
    - Never proceed to Phase 3.5 with all-empty result arrays for a non-trivial group

    The result file schema MUST match `rpc-auditor.md` (canonical):
    - Findings use `evidence: { code_lines: [...] }` — NOT `code_evidence: "..."`
    - Coverage uses `coverage_report: { methods_in_group, methods_analyzed, ... }` — NOT `coverage: { analyzed, total }`
    - false_leads use `entry_point` or `function` for the method name field

14. **Step 0 — Reachability Discovery (MANDATORY before analysis)**: For each method in this batch, read the handler code and determine which caller classes can reach it. Do NOT use batch identifier or pre-assigned group labels as your threat model. Read the actual code:
   - Does the handler call `I_RpcBindingInqLocalClientPID`, `I_RpcBindingIsClientLocal`, `GetNamedPipeClientProcessId`, or similar? → Local-only; **continue with local attacker model** (this is a threat model pivot, NOT a false lead).
   - Does it call `SsCheckAccess`, `AccessCheck`, `CheckTokenMembership`? → Privilege-gated; determine required level.
   - Does it have no checks? → Both remote and local with no authentication.
   Finding a local-transport gate is **NOT grounds for a false lead**. It is a **threat model pivot**: conclude local callers can reach this method, then continue: what can a Medium-IL local process cause SYSTEM to do?

The scanner drives its own depth expansion via Shell.  Do NOT batch-fetch code
for the scanner.  Do NOT launch a second scanner instance for deeper depths.

**Escalation handling:** If a scanner returns `status: "needs_escalation"`,
resolve the request and resume the SAME instance via `Task(resume=<agent_id>)`.
Provide ONLY the requested data -- no analysis, no summaries.

**Status (after):** `Scanner complete: <F> findings across <G> groups, <FL> false leads, <N> functions analyzed`

Collect findings from all group scanners.

**Prior Findings Regression Checklist:** Before launching scanners, the
coordinator checks for prior `.findings.json` with
`helpers.report_comparison.discover_reports(f"extracted_code/{module}/reports", "rpc")`.  If a prior scan exists for
the same module and scan type, include the prior `true_positive` function
names in the scanner's initial context:

> "The following functions were identified as vulnerable in a prior scan:
> [prior_tp_names].  You MUST independently re-verify each one.  If you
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
     c. Launch ONE fresh rpc-auditor Task per batch with:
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
3. `extract_function_data.py` command template with `db_path`
4. Explicit permission to read any function beyond `must_read`
5. Reference material paths

Skeptic prompt:

> "You are an independent skeptic verifier for an RPC security audit finding.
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
> 1. IMPERSONATION FLOW: Re-read the RPC handler code. Is `RpcImpersonateClient`
>    actually missing, or called on a different path?  Check assembly.
> 2. ACCESS CHECK COVERAGE: Is the access check truly absent, or is it in a
>    wrapper function the scanner didn't follow?
> 3. REACHABILITY: Is the vulnerable path actually reachable from the RPC
>    dispatch?  Check for dead code or conditional compilation.
> 4. EXPLOITABILITY: Write the exact RPC call sequence (opnum, parameters) that
>    triggers the vulnerability.  If you cannot, explain why.
> 5. REACHABILITY DECODE: Independently decode the security callback's
>    opnum-range logic.  Confirm whether the opnum is reachable by the
>    attacker model claimed in the finding (remote vs local-only).  Check
>    `RPC_CALL_ATTRIBUTES_V2_W` fields and `IsClientLocal` gating.
>
> **Mandatory Post-Verdict: Missed Exploitation Classes** (regardless of TRUE/FALSE):
>
> Enumerate exploitation scenarios the scanner DID NOT mention:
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
> 6. SEVERITY CALIBRATION: Verify the scanner's severity tier using the NTLM
>    Coercion Severity Matrix in `rpc_vulnerability_patterns.md`.  Cite the
>    exact matrix row and any downgrade/upgrade criteria applied.  State which
>    threat model drives any disagreement with the scanner's tier.
> 7. CALLER IDENTITY: Read the security callback for this interface.  Verify
>    what caller identity checks it performs (CheckTokenMembership,
>    PrivilegeCheck) using the callback's outbound_xrefs (IDA ground truth,
>    not decompiled regex).  If CheckTokenMembership is present, decode the
>    SID being checked.  If the callback is opnum-conditional, verify which
>    opnums are exempt.  Compare with the scanner's reachability assessment.
> 8. CALL ATTRIBUTES BYPASS: If the finding's interface has
>    `uses_call_attributes: True` in its callback policy, verify whether the
>    call-attributes bypass path enables a less-privileged caller to reach
>    the handler without the identity check.  Read the callback code.
>    Identify which field values skip the impersonation block.  Determine
>    if any kernel-mode forwarder (srv2.sys, srvnet.sys) could inject those
>    attribute values with remote client data.
>
> CONSIDER YOU MAY BE WRONG.  FULLY TEST ALL OTHER POSSIBILITIES.
> Use at least 2 independent methods: (1) decompiled code, (2) assembly."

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
   `RtlValidRelativeSecurityDescriptor`, `SafeArrayAccessData`, etc.) — AND
   `lenses_applied` does not include a data/input validation lens
5. A `false_leads[]` entry dismisses a function as a "pure oracle" (returns a
   result to the caller with no server-side privileged action) — verify: what
   does the CALLER of this RPC method do with the access check result?  Read
   inbound xrefs of the RPC handler to find downstream privileged operations
   that rely on this oracle.  If the oracle is the sole gate for a privileged
   operation, a bypass in the oracle's validation logic IS exploitable.

For each qualifying dismissal, launch a `security-auditor` subagent:

> "The scanner dismissed [method] as a false lead: '[dismissal_reason]'.
> Lenses applied: [lenses_applied].  Independently verify whether the
> dismissal is correct.  Check ALL vulnerability classes for this IPC type,
> not just the ones the scanner evaluated."

**Status (after):** `Dismissal check: <N> dismissals verified, <R> reversed to findings`

If any dismissal is reversed, add the reversed item to findings before Phase 5.

## Report and Comparison Checklist (MANDATORY)

Before considering the command complete, verify the following.  Violations
invalidate the scan.

- [ ] Phase 5a: Markdown report written to
      `extracted_code/<module>/reports/rpc_audit_<YYYYMMDD_HHMM>.md`
- [ ] Phase 5b: Companion `.findings.json` written alongside the report
      (same stem, `.findings.json` extension)
- [ ] Phase 6: Cross-report comparison executed -- either (a)
      `## Previous Findings Comparison` appended to report and comparison
      summary presented to the user, or (b) "First RPC audit for this module"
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

**Status (before):** `Writing RPC audit report...`

Write markdown report to `extracted_code/<module>/reports/rpc_audit_<YYYYMMDD_HHMM>.md`.

Report structure:

1. **Executive Summary** -- module, interface, method count, finding count,
   overall severity
2. **RPC Interface Overview** -- UUID, version, transport, security callback
3. **Auth-Level Group Analysis** -- per-group: methods, findings, clean methods
4. **Findings (Ranked)** -- each finding with severity, call chain, evidence,
   exploitation, remediation
5. **False Leads** -- dismissed hypotheses with reasoning
6. **Coverage Summary** -- methods analyzed, MUST_READ coverage, depth reached
7. **Provenance** -- workspace path, DB path, timestamp

### Phase 5 Companion JSON

Write `.findings.json` companion alongside the report:

```json
{
  "scan_type": "rpc_audit",
  "module": "<module>",
  "timestamp": "<ISO-8601>",
  "db_path": "<db_path>",
  "rpc_interfaces": [...],
  "auth_level_groups": {...},
  "true_positives": [...],
  "false_positives": [...],
  "false_leads": [...],
  "coverage_summary": {...},
  "provenance": {...}
}
```

### Phase 6 -- Cross-Report Comparison

**Status (before):** `Checking for previous RPC audit reports...`

1. Use `helpers.report_comparison.discover_reports(f"extracted_code/{module}/reports", "rpc")` to find previous
   `.findings.json` files with `scan_type: "rpc_audit"` for the same module
2. If no previous report exists: state "First RPC audit for this module"
3. Otherwise: load the most recent previous companion, run
   `compare_findings(current, previous)`, append `## Previous Findings
   Comparison` section to the markdown report
4. Present comparison summary to the user

**Status (after):** `Cross-report: <R> recurring, <N> new, <M> missed` or
`First RPC audit for this module`

## Command Completion Criteria

The command is **NOT complete** until all of the following are true:

1. The markdown report exists at `extracted_code/<module>/reports/rpc_audit_<timestamp>.md`
2. The `.findings.json` companion exists at the same path with `.findings.json` replacing `.md`
3. Phase 6 has been executed: either a `## Previous Findings Comparison`
   section was appended to the report, or the user was told "First RPC audit
   for this module"

Do NOT consider the audit complete after Phase 4 (skeptic verification).
Phases 5 and 6 are mandatory -- even when there are zero findings.

4. The scratchpad Status is set to `DONE` (triggers stop hook cleanup).

## Output

- **Chat**: Executive summary, ranked findings with exploitation details,
  coverage stats, recommended next steps
- **Disk**: Report at `extracted_code/<module>/reports/rpc_audit_<YYYYMMDD_HHMM>.md`
- **Disk**: Companion at `extracted_code/<module>/reports/rpc_audit_<YYYYMMDD_HHMM>.findings.json`
- **Workspace**: Full pipeline artifacts at `<run_dir>/`

## Error Handling

| Failure | Recovery |
|---------|----------|
| Module not found | List available modules with `find_module_db.py --list` |
| No RPC methods found | Report "Module has no RPC handler entry points", suggest `/rpc <module>` to check |
| Group scanner stalls | Resume once; if still stuck, skip group and note in report |
| Skeptic timeout | Mark finding as "UNVERIFIED", include in report with caveat |
| Cross-module DB missing | Note reduced coverage, continue with available data |
| No previous report for comparison | State "First RPC audit for this module", skip comparison |

## Degradation Paths

| Missing Data | Impact | Mitigation |
|-------------|--------|------------|
| RPC index not populated | Cannot get interface UUID/version | Audit proceeds with entry point data only |
| Module profile absent | No scale/API profile context | Threat model built from DB data only |
| No decompiled code for function | Cannot analyze that method | Note gap, use assembly if available |
| Tracking DB absent | No cross-module resolution | Single-module analysis only |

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
