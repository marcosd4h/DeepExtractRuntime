---
description: Security-critical constants and gates in decompiled code must be verified against assembly immediates before they drive verdicts. Applies to any finding whose classification depends on a numeric constant, SID, flag, or comparison read from decompiler output.
alwaysApply: true
---

# Verify Security Constants in Assembly

Decompiler output can misrepresent immediate constants in ways that change
security verdicts. Any constant that drives a finding's classification
(the RID of a SID a callback checks, a flag mask, a version comparison, a
buffer size) must be verified against the raw assembly immediate before the
verdict is recorded.

## The Failure That Motivates This Rule

A security callback's SID construction was read from the decompiler as
subauthority `0x22A` (554, Pre-Windows 2000 Compatible Access, a famously
weak group), suggesting the gate was weaker than reported. The assembly
showed `mov r9d, 220h`: the constant is `0x220` (544,
`BUILTIN\Administrators`). The decompiler listing itself was correct on
re-read; the misread happened in analysis. One nibble of difference
changed the entire attacker-position claim.

## Procedure

1. Extract the assembly of the function from the analysis DB using
   `extract_function_data.py <db_path> --id <N> --json` (field
   `assembly_code`) or `helpers/assembly_citation.py`.
2. Locate the immediate: raw `mov`/`push`/`cmp`/`test` immediates are
   authoritative; decompiler formatting, hex-vs-decimal column headers, and
   mental hex-to-decimal conversion are not.
3. Cross-check at least one OTHER site in the module that builds the same
   constant (a sibling SID constructor, an identically-shaped check). Two
   or three independent sites encoding the same value confirm the read.
4. Only then record the constant in the finding.

## Well-Known Values Worth Memorizing

- S-1-5-32-544 `BUILTIN\Administrators`; 545 Users; 546 Guests; 551
  Backup Operators; 554 Pre-Windows 2000 Compatible Access.
- `SECURITY_NT_AUTHORITY` = 5 (SID authority), constructed in assembly as
  a word `0x0500` write into the authority value's high bytes.
- Remote UAC: non-RID-500 local-admin network logons carry 544 as
  deny-only (`SE_GROUP_USE_FOR_DENY_ONLY`), so `CheckTokenMembership`
  returns FALSE for them; RID-500 and domain-admin tokens pass. The remote
  gate is therefore RID-500-or-domain-admin, never weaker.

## Kernel-Side Facts for Token-Gate Analysis

When a gate rests on token group membership, these Windows kernel facts
close kernel-mediated bypass hypotheses:

- `SepAdjustGroups` (`NtAdjustGroupsToken`) refuses to enable a deny-only
  group (`STATUS_CANT_ENABLE_DENY_ONLY`); the UAC-filtered marking is
  irreversible from user mode.
- `NtSetInformationToken` excludes `TokenGroups` from settable classes.
- Token minting requires `SeCreateTokenPrivilege` (LSASS only); `ksecdd`
  contains no token-minting code (pure handle/impersonation forwarding).
- Kerberos group membership arrives only in KDC-signed PACs; NTLM
  negotiate flags cannot inject groups.
- No TOCTOU: token queries take the token ERESOURCE shared; a remote
  client holds no token handle and no thread control in the server.

Relay calculus for membership-gated interfaces: coerced SYSTEM outbound
authentication (Spooler/DFSR) carries the machine account, whose token
lacks the target's local Administrators; only user-context domain-admin
authentications relay through such gates.
