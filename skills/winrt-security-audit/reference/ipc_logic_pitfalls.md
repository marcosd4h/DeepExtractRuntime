# IPC Logic Audit Pitfalls

Common false-positive patterns in logic audits of IPC interface implementations.
These pitfalls are specific to logic-level analysis (impersonation, access checks,
privilege management) and complement the memory-corruption-focused
`decompiler_pitfalls.md`.

## Pitfall 1 — NT Object Namespace Path Construction

- `swprintf(buf, L"\\\\??\\\\%s", win32_path)` where `win32_path = \\\\server\\share`
  produces `\\??\\ \\server\share` — the NT object manager parses this as
  `\server\share` inside DosDevices, finds nothing, and returns
  `STATUS_OBJECT_NAME_NOT_FOUND`.
- Valid NT UNC format is `\\??\UNC\server\share` (via the DosDevices `UNC`
  symlink → `\Device\Mup`).
- **Consequence:** `NtOpenFile`/`NtCreateFile` with a `\\??\\`-prefixed Win32
  UNC path does NOT trigger outbound SMB/NTLM. Mark as FALSE_POSITIVE for
  NTLM coercion.
- **Verification:** Check whether the path argument is built with `\\??\UNC\`
  prefix or passed through `RtlDosPathNameToNtPathName_U` before filing an
  NTLM coercion finding.

## Pitfall 2 — Global Flag Lifecycle: Entry-Point Initialization

- Service-mode global flags are typically set during module initialization
  BEFORE the IPC endpoint is registered and callable by clients.
- Searching only the "security object creation" function for flag write sites
  is insufficient — it will miss the initialization chain.
- **Consequence:** A flag that appears to never be set (based on shallow
  write-site analysis) may always be `1` at runtime. `dword_flag == 0` paths
  gating access checks may be unreachable.
- **IPC-type registration APIs to check (flag must be set BEFORE these):**
  `RoGetActivationFactory` / `RoActivateInstance` / `DllGetActivationFactory`
- **Verification:** Before filing an access-check-bypass finding for a
  flag-gated check, trace ALL write sites for the flag address from
  `ServiceMain` / `DllMain` / `DllGetActivationFactory` forward, including sub-initializers.

## Pitfall 3 — Session Reuse vs. New NTLM Authentication

- After `OpenPrinterW(\\\\attacker\\share, ...)` succeeds and establishes an
  SMB session, subsequent calls on the same handle reuse the existing
  authenticated session.
- A second distinct NTLM coercion event requires the attacker to force session
  teardown first.
- **Consequence:** A call chain calling the same UNC-resolving API twice on the
  same handle produces one NTLM event, not two. Do not double-count coercion
  primitives across chained calls without verifying handle lifecycle.

## Pitfall 4 — NULL Token in CheckTokenMembership

- `CheckTokenMembership(NULL, SID, &IsMember)` uses the thread's impersonation
  token when present; when the thread is NOT impersonating, it falls back to
  the **process token** (SYSTEM).
- **Consequence:** A `CheckTokenMembership(NULL, ...)` call without prior
  impersonation checks whether SYSTEM is a member of SID — almost always
  `TRUE` for `BUILTIN\Administrators`. This is NOT an access control check
  on the caller.
- **Verification:** Confirm impersonation state before the call. If no
  impersonation, the check is a no-op for access control purposes.

## Pitfall 5 — Privilege Already Held (RtlAdjustPrivilege OldValue)

- `RtlAdjustPrivilege(privilege, Enable=TRUE, ForThread=FALSE, &OldValue)`
  stores the previous enable state in `OldValue`. When the process already
  holds the privilege as enabled, `OldValue = 1`.
- Not restoring `OldValue = 1` is functionally a no-op.
- **Static analysis limitation:** The scanner cannot determine `OldValue` at
  runtime. Use the service identity to assess the default privilege state:
  - **LocalSystem services:** Most privileges are enabled by default.
    `OldValue` is almost certainly `1`. Finding severity is LOW.
  - **NetworkService / LocalService:** Fewer privileges enabled. Finding
    severity is MEDIUM.
  - **Custom service account:** Privilege state unknown. Finding severity
    is MEDIUM-HIGH.
  - Service identity is available from `file_info.json` or `module_profile.json`.
- **Consequence:** A "privilege not restored" finding for a LocalSystem service
  is LOW severity unless the privilege is one that LocalSystem does NOT hold
  by default (rare).
- **Verification:** (1) Check `ForThread` — if `1` (thread-scoped), impact is
  limited. (2) Check service identity for default privilege state. (3) Check
  whether `OldValue` is used after the call.
