# ADR-004 — Capability and information-flow security

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Deny-first locally approved typed capability, exact sink/provenance and verified AuthContext; model proposer only.

## Alternatives and consequences
Prompt-only/reviewer-only security insufficient; OPA/Cedar deferred until complexity measured.

## Validation and exit criteria
Negative controls and canary sink tests; role isolation and graph constraints.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
