---
description: Premise Verification -- Verify Load-Bearing Semantic Claims Before Concluding Exploitability
alwaysApply: false
paths:
  - ".claude/commands/audit.md"
  - ".claude/commands/scan.md"
  - ".claude/commands/taint.md"
  - ".claude/commands/memory-scan.md"
  - ".claude/commands/ai-logical-bug-scan.md"
  - ".claude/commands/batch-audit.md"
  - ".claude/commands/com-audit.md"
  - ".claude/commands/rpc-audit.md"
  - ".claude/commands/winrt-audit.md"
  - ".claude/commands/dispatch-audit.md"
  - ".claude/agents/security-auditor.md"
  - ".claude/agents/logic-scanner.md"
  - ".claude/agents/memory-corruption-scanner.md"
  - ".claude/agents/taint-scanner.md"
globs:
  - ".claude/commands/audit.md"
  - ".claude/commands/scan.md"
  - ".claude/commands/taint.md"
  - ".claude/commands/memory-scan.md"
  - ".claude/commands/ai-logical-bug-scan.md"
  - ".claude/commands/batch-audit.md"
  - ".claude/commands/com-audit.md"
  - ".claude/commands/rpc-audit.md"
  - ".claude/commands/winrt-audit.md"
  - ".claude/commands/dispatch-audit.md"
  - ".claude/agents/security-auditor.md"
  - ".claude/agents/logic-scanner.md"
  - ".claude/agents/memory-corruption-scanner.md"
  - ".claude/agents/taint-scanner.md"
---

# Premise Verification -- Verify Load-Bearing Semantic Claims Before Concluding Exploitability

## Core Principle

A finding's exploitability or impact often rests on a semantic claim
about what a numeric value, enum constant, flag bit, or status code
means. When this claim is wrong, the entire finding collapses: the
"vulnerable" code path is actually the safe path, the "bypassed"
check is actually the correct behavior, the "attacker-controlled"
value is actually benign. Verifying these claims against authoritative
sources BEFORE investing effort in deep exploitation or reporting is
mandatory.

This rule applies to ALL load-bearing semantic claims: RFC-defined
constants, binary-internal enums, flag bits, and resource/allocator
handle identity (heap handles, allocator globals).

## Definitions

### Load-Bearing Semantic Claim

A claim about the meaning of a numeric value, enum constant, flag
bit, or status code where the finding's exploitability or impact
depends on the claim being correct. If the claim is wrong, the
finding's conclusion (vulnerability exists, check is bypassed, data is
corrupted, etc.) does not hold.

Falsification test: "If this value means X instead of Y, does the
finding's exploitability or impact collapse?" If yes, the claim is
load-bearing and MUST be verified. If no (the finding holds regardless
of the value's meaning), the claim is not load-bearing and
verification is optional.

### Authoritative Source

The definitive reference for a semantic claim's meaning:

| Claim classification | Authoritative source |
|---|---|
| `rfc_constant` | The RFC or published standard that defines the constant |
| `binary_internal_enum` | The binary's own decompiled code (e.g., a `*ToString` or logging function that maps values to string literals) |
| `flag_bit` | The RFC or SDK header that defines the flag bit, OR the binary's decompiled code if the flag is binary-internal |
| `resource_handle_identity` | Sole writer(s) of the handle/global in decompiled code and xrefs (e.g. `GetProcessHeap` vs `HeapCreate` / custom heap) |
| `none` | No semantic claim is made; nothing to verify |

## When This Applies

This rule applies to EVERY finding that makes a load-bearing
semantic claim about a numeric value, enum constant, flag bit, or
status code. This includes:

- Protocol message types, opcodes, status codes, error codes
- Cryptographic or validation states (e.g., DNSSEC SECURE/INSECURE/BOGUS)
- TLS alert types, cipher suite identifiers
- Internal enum values defined within the binary
- Flag bits in protocol headers or internal structures
- Heap or allocator handle identity claims (e.g., CWE-762 mismatched
  free: module heap global vs `LocalAlloc` / process heap /
  `CoTaskMemAlloc` / custom heap)

It does NOT apply to findings where the vulnerability is purely
structural (buffer overflow from an unchecked length field, UAF from a
refcount race) with no semantic claim about what a value means.
Mismatched-free claims that name two allocators or a module heap global
ARE semantic identity claims and DO apply.

## Procedure

### Step 1 -- Enumerate Claims

For each finding, enumerate every semantic claim the finding makes
about a numeric value, enum constant, flag bit, or status code. Record
each claim with:

- The value (e.g., "status 1")
- The claimed meaning (e.g., "SECURE")
- Where in the finding the claim appears (finding text, call path,
  impact rationale)

### Step 2 -- Classify Each Claim

Classify each claim into the closed-set vocabulary:

| Classification | When to use |
|---|---|
| `rfc_constant` | The value is defined by an RFC or published standard |
| `binary_internal_enum` | The value is an enum internal to the binary, with its mapping in decompiled code |
| `flag_bit` | The value is a flag bit in a bitmask field |
| `resource_handle_identity` | The finding claims two resource handles or allocators are distinct (or the same); identity must be proven from sole-writer evidence |
| `none` | No semantic claim is made (nothing to verify) |

### Step 3 -- Verify Each Load-Bearing Claim

For each load-bearing claim, verify against the authoritative source
using the branch corresponding to its classification.

#### RFC Constant Branch

Confirm the value-to-meaning mapping against the authoritative standard:

1. Identify the RFC, MS-RPC/Windows protocol spec, or SDK header that
   defines the constant.
2. Locate the exact section defining the value-to-name mapping (e.g.,
   IANA registry, message-type table, status code table).
3. Confirm the finding's claimed mapping matches the specification.
4. Record the specification citation, exact snippet, and whether it
   confirms or refutes the claim.

If the specification is unavailable or the constant is an undocumented
vendor extension, record `verification_result: "inconclusive"` with the
reason.

#### Binary-Internal Enum Branch

Search the module's own decompiled code and string literals using
`unified_search.py` and `extract_function_data.py` to locate `*ToString`,
tracing/ETW formatting, or switch-table functions that map the numeric
value to symbolic string names:

```bash
python .claude/helpers/unified_search.py <db_path> --query "ToString" --json
python .claude/skills/decompiled-code-extractor/scripts/extract_function_data.py \
  <db_path> --function <ToString_function_name> --json
```

Compare the binary's own value-to-string mapping against the finding's
claim. If the finding claims "value 1 = SECURE" but the binary maps
"value 1 = INSECURE" or "Pending", the claim is **refuted**. Also verify
numeric constants against assembly immediates per
`assembly-verify-security-constants.md`.

#### Flag Bit Branch

Verify the bit position and meaning against the authoritative spec or
the binary's own decompiled code and assembly masks (`test`/`and`/`or`
immediates). Flag bits may require checking both the public spec and
vendor-specific internal extensions.

#### Resource Handle Identity Branch

For heap/allocator handle identity claims (CWE-762 and related):

1. Enumerate every write to the handle global via data xrefs and
   decompiled assignments (sole-writer search using
   `helpers/field_lifecycle_tracer.py` or `unified_search.py`).
2. Identify the RHS of each write (`GetProcessHeap`, `HeapCreate`,
   imported allocator, another global, etc.).
3. Verify whether the allocated and freed handles are provably distinct.

Map `verification_result` as follows:

| Sole-writer evidence | `verification_result` for a CWE-762 "distinct heaps" claim |
|---|---|
| Sole writer assigns the process/default heap (e.g. `GetProcessHeap`) | `refuted` (handles are the same; mismatched-free premise collapses) |
| Sole writer assigns a distinct heap (`HeapCreate`, private heap) | `verified` (identity claim holds; proceed to free-site proof) |
| Multiple writers disagree on the RHS, or writers disagree with live state | `inconclusive` |
| No writers found (unresolved xrefs / cross-module only) | `inconclusive` |

A CWE-762-style finding MUST record a `resource_handle_identity`
claim before claiming exploitability.

### Step 4 -- Record the Premise Verification

Record the verification result in the finding's structured evidence:

```json
{
  "premise_verification": {
    "claims": [
      {
        "value": "1",
        "claimed_meaning": "SECURE",
        "classification": "binary_internal_enum",
        "authoritative_source": "TrustAnchorStateToString decompiled code",
        "verification_result": "refuted",
        "evidence": "Binary mapping: 1 -> Pending, not SECURE",
        "load_bearing": true,
        "load_bearing_justification": "Finding claims status 1 = SECURE enables trusting forged data; if 1 = Pending, the resolver does not trust the data and impact collapses"
      }
    ],
    "refutation_dimension": "premise"
  }
}
```

### Step 5 -- Gate on Load-Bearing Inconclusive

If any load-bearing claim has `verification_result: "inconclusive"`:

- Do NOT upgrade the finding to confirmed/exploitable.
- Mark it blocked/inconclusive with the specific unverified premise.
- Attempt an alternative verification path (different spec section,
  sibling `*ToString` or logging function, raw assembly check) before
  accepting inconclusive.

## REFUTED_ON_PREMISE Verdict

When a load-bearing claim is `refuted` (the authoritative source
contradicts the finding's claim), classify the finding as
`REFUTED_ON_PREMISE`. This is distinct from `REFUTED` (code pattern is
wrong) and `FALSE_POSITIVE` (not a vulnerability at all): the code
pattern may exist, but the interpretation of what the values mean is
wrong, so the exploitability/impact conclusion collapses.

Requirements for `REFUTED_ON_PREMISE`:

- At least one claim with `verification_result: "refuted"`
- `load_bearing: true` on that claim
- Concrete `load_bearing_justification` explaining why the finding
  collapses
- `refutation_dimension` set to `"premise"`

## Anti-Patterns

| Anti-pattern | Why wrong |
|---|---|
| Trusting a claim about a value's meaning without verification | Similar numberings across protocols and binaries are easily confused; the claim may be wrong |
| Classifying a load-bearing claim as `none` to skip verification | Risks wasted analysis and false high-severity reports on a false premise |
| Using keyword matching on finding text to classify claims | Naive heuristic; classification must reflect semantic content |
| Concluding exploitability with an inconclusive load-bearing claim | If the premise is false, the finding collapses |
| Recording `REFUTED_ON_PREMISE` without `load_bearing_justification` | Fails to prove the refuted constant actually invalidates the finding |

## Portability

The premise verification principle is target-agnostic. The closed-set
vocabulary (`rfc_constant`, `binary_internal_enum`, `flag_bit`,
`resource_handle_identity`, `none`) applies to any binary on any
platform -- file parsers, RPC/COM/WinRT servers, kernel drivers, or
user-mode services.
