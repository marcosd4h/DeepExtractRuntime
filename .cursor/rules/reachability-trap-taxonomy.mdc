---
description: Closed set of reachability trap classes a scanner must check when tracing a value from the attacker entry to the sink. Defines identity gates, direction inversions, aliased buffers, host-internal producers, cross-module invariants, and EPM registration vs dispatch with deterministic assembly verification.
alwaysApply: true
---

# Reachability Trap Taxonomy

A finding that reaches a sink through a dispatch or producer gate is not
exploitable from the attacker position unless the gate admits the attacker.
Before recording a finding as attacker-reachable, check each of the following
trap classes along the traced path from the attacker entry to the sink. A trap
that rejects the attacker is a reachability barrier, not an
attacker-controllable guard.

## Trap Classes

### `identity_gate`

A dispatch gate that rejects based on the sender's identity, privilege level,
or role. When a handler is dispatched with an identity or role flag set, read
the comparison (and assembly immediates per
`assembly-verify-security-constants.md`) that implements the gate and confirm
the attacker's identity passes it.

Example instance: a channel validator gated on a loopback/internal-only flag
compares the sender's identity pointer or SID against an internal singleton
global, rejecting any external client before the handler executes.

### `direction_inversion`

A consumer that reads data in the opposite direction the finding assumed. A
function that consumes a server-to-client or host-to-peer ring/channel rather
than the attacker-to-server ring/channel is not attacker-driven, because the
server owns the write index and the attacker cannot position a wrap or craft
the buffer contents.

### `aliased_buffer`

A buffer whose memory is mapped or aliased more than once (e.g., double-mapped
ring buffers), so a contiguous access that crosses the logical boundary stays
within the mapped virtual range and cannot fault or overflow adjacent objects.
This class applies to ring and stream buffers. Record `not_applicable` for
targets without such buffers.

### `host_internal_producer`

The value at the sink is produced or rebuilt by a server/host-internal
producer the attacker cannot influence. Trace the field's provenance from the
entry point to the sink (using `helpers/data_flow_tracer.py` or
`helpers/field_lifecycle_tracer.py`); a value introduced by an internal copy,
default, or validated rebuild is not attacker-controlled.

### `cross_module_invariant`

A validation or bound enforced in a different module that the finding did not
read. A value that crosses a module boundary must be checked against the
producer module's emitted shape and the consumer module's expected shape
before the sink is declared reachable.

### `epm_registration_vs_dispatch`

An RPC interface believed unreachable because it registers no endpoint in the
endpoint mapper (EPM). EPM registration is a discovery mechanism, not a
dispatch gate: the RPC runtime dispatches binds for any interface the hosting
process registered onto any transport that process listens on. A zero-endpoint
interface may still be reachable through fully-bound handles to any listener
of the hosting process (for example, TCP 135 or a named pipe on a shared
service host). Treat `is_remote_reachable: false` as EPM-undiscoverable, not
necessarily network-unreachable, and check the hosting process's active
listeners before recording a local-only attacker position.

## Enforcement

The reachability question is answered by the attacker-reachability trace
(call graph + gate assembly verification + data provenance) and runtime
verification when available, never by advisory summary fields alone
(`primitive_path`, `trigger_feasibility`, `attacker_position`, `race_window`).
Those fields are advisory context only.
