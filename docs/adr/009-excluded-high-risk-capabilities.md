# ADR-009 — Excluded high-risk capabilities

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Payment, banking, employer access, password-manager bulk and unrestricted admin unavailable in V3.

## Alternatives and consequences
Expanding scope requires separate threat model and owner policy; never-list alone not boundary.

## Validation and exit criteria
Gate permanently disabled, negative policy and sink fixtures.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
