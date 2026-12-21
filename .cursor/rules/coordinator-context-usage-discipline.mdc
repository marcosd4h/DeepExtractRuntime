---
description: Coordinator must not claim context pressure without a measured context-usage signal above 80 percent.
alwaysApply: true
---

# Coordinator Context-Usage Discipline

Multi-step analysis coordinators operate within large context windows and
delegate heavy per-function payloads to workspace artifacts (`results.json`
and `summary.json`). Claims of context pressure or workflow abbreviation
require a measured signal, not guesswork.

## Measured Signal

When the host runtime or stop hook provides a measured context-usage estimate
(for example, derived from transcript byte size or platform token telemetry),
use that measured percentage as the sole trigger for context-pressure
decisions.

## Claim Discipline

- The coordinator MUST NOT claim context pressure, claim context constraints,
  or abbreviate required workflow steps unless a measured estimate in the
  current turn indicates usage above **80 percent** of the active context
  window.
- The 80 percent figure is a conservative starting policy constant for
  communication discipline, not a hard platform cutoff.
- When no measured context-usage signal is present in the current turn, the
  coordinator MUST NOT claim context pressure or skip steps on speculation.
- Conversation length or tool-call count alone is not a proxy for context
  usage (workspace handoff keeps coordinator context compact even across many
  steps).
- When measured usage exceeds 80 percent, the coordinator MUST still finish
  the current in-flight batch and persist state cleanly to its workspace
  manifest and session scratchpad before yielding so work is never abandoned
  mid-run.
