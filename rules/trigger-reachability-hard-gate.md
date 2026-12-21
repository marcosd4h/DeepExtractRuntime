---
description: Structurally enforce trigger-reachability verification as a hard gate -- do not run more than 100 race or crash trigger attempts without a reachability artifact proving the input reaches the vulnerable function. Prevents wasted attempts on triggers that never hit the vulnerable code path.
alwaysApply: false
paths:
  - ".claude/commands/audit.md"
  - ".claude/commands/scan.md"
  - ".claude/commands/taint.md"
  - ".claude/commands/memory-scan.md"
  - ".claude/commands/ai-logical-bug-scan.md"
  - ".claude/commands/hunt-execute.md"
  - ".claude/commands/hunt-plan.md"
  - ".claude/commands/com-audit.md"
  - ".claude/commands/rpc-audit.md"
  - ".claude/commands/winrt-audit.md"
  - ".claude/commands/dispatch-audit.md"
globs:
  - ".claude/commands/audit.md"
  - ".claude/commands/scan.md"
  - ".claude/commands/taint.md"
  - ".claude/commands/memory-scan.md"
  - ".claude/commands/ai-logical-bug-scan.md"
  - ".claude/commands/hunt-execute.md"
  - ".claude/commands/hunt-plan.md"
  - ".claude/commands/com-audit.md"
  - ".claude/commands/rpc-audit.md"
  - ".claude/commands/winrt-audit.md"
  - ".claude/commands/dispatch-audit.md"
---

# Trigger-Reachability Hard Gate

## Core Principle

A trigger or reproducer that does not reach the vulnerable function cannot
trigger the vulnerability, regardless of how many attempts are run. Running
thousands of race or crash attempts without first confirming the input reaches
the vulnerable function is the single most common waste of dynamic
verification effort. This rule makes reachability confirmation a hard gate.

## When This Applies

This rule applies to EVERY live verification workflow where a reproducer must
reach a specific function, state, or code path to trigger a vulnerability
(race conditions, NULL-derefs, parser bugs, protocol handlers, and
dispatch-table handlers). It does not apply to broad resource-exhaustion
checks where the target is the entire service under load.

## The Hard Gate

Do NOT launch more than **100 race or crash attempts** for a finding without
first producing a **reachability artifact** proving the trigger reaches the
vulnerable function. A reachability artifact is ONE of:

| Artifact | How to produce | Distortion |
|---|---|---|
| ETW / WPP trace | Start an ETW/WPP trace with the target's provider before one trigger invocation; confirm the target-specific event fires | None (no timing distortion) |
| Service-state mutation | Observe a target-specific side effect proving the vulnerable path ran (cache entry created, counter incremented, log line emitted) | None |
| Breakpoint hit | Set a debugger breakpoint (`bu <module>!<function> ".echo REACHED; g"`); run ONE trigger; confirm `REACHED` appears | Debugger timing distortion (supplementary evidence) |
| TTD trace | Record a bounded Time Travel Debugging trace during one trigger invocation; replay and confirm the vulnerable function appears in the trace | Recording overhead (supplementary evidence) |

Non-invasive artifacts (ETW, service-state mutation) are preferred and MUST
be attempted before invasive artifacts (breakpoints, TTD).

## Window-Contention Artifact (Race / Double-Free / UAF Findings)

A function-level reachability artifact (the vulnerable function was reached)
does NOT prove a race is winnable. For a race, double-free, or UAF finding,
the decisive question is whether TWO threads can touch the vulnerable object
concurrently inside the critical region. Before spending a large iteration
budget, produce a **window-contention artifact**:

| Artifact | How to produce | What it proves |
|---|---|---|
| Hardware watchpoint thread-map | `ba r 8 <obj+field>` (or `ba w 8` on the free/state field); run the trigger; record thread IDs and timestamps | Two distinct thread IDs within the window = contention possible; single thread or strict lock-alternation = serialized, race structurally blocked |
| TTD thread-map | Bounded TTD trace of the trigger run; replay with breakpoints on the free and the use; record thread IDs | Two thread IDs across free and use = cross-thread; same thread ID = sequential |
| Concurrent-completion log | Breakpoints logging thread ID and object address on both competing operations during the trigger | Same object address on two threads concurrently = contention; single-threaded = serialized |

**Budget gate:** if the window-contention artifact shows the object is only
ever touched by one thread at a time (dispatch-serialized), the race is
structurally blocked for that trigger category. Do NOT spend the flood budget
on that trigger; pivot to a trigger variant that executes on a different
thread (e.g., timer/callback/async worker) or mark the path `TRIGGER_BLOCKED`
citing the serialization barrier.

**Capture reliability:** a failed or empty debugger capture is NOT evidence
of no contention. Fix the capture path first; an inconclusive measurement
leaves the finding `INCONCLUSIVE`, not `BLOCKED`.

## Gate Enforcement

| State | Action |
|---|---|
| Attempt count < 100 AND no reachability artifact | Bounded exploration allowed to establish reachability |
| Attempt count = 100 AND no reachability artifact | **BLOCK**: stop attempts; do not mark the verification item complete until a reachability artifact is produced or a trigger mechanical defect is documented |
| Reachability artifact produced | Proceed with bounded verification; record `trigger_verified: true` if a structural runtime barrier is later proven |
| Trigger confirmed NOT to reach target | Record `trigger_verified: false` with the concrete mechanical defect in the trigger; fix the trigger before retrying |

## Anti-Patterns

| Anti-pattern | Why wrong |
|---|---|
| Running 5,000+ race attempts with no reachability confirmation | Cannot distinguish "race window too narrow" from "trigger never reached the function" |
| Declaring a structural runtime block after thousands of blind attempts | May be a broken trigger rather than a real structural barrier |
| Using an invasive breakpoint as the FIRST reachability check | Debugger timing distortion may alter whether the trigger fires; prefer non-invasive tracing first |
| Treating "target did not crash" as proof the trigger did not fire | No crash is consistent with both "reached but race not won" and "never reached"; only a reachability artifact distinguishes them |

## Portability

The 100-attempt cap and reachability-artifact menu (tracing, state mutation,
breakpoints, TTD) are target-agnostic. On non-Windows platforms substitute
the equivalent non-invasive tracer (e.g., `ftrace` on Linux, `DTrace` on
BSD/macOS).
