# ADR-006 — Local embeddings and model gateway

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Gateway owns all model calls and reservations; local embeddings default, no hosted local-only fallback.

## Alternatives and consequences
Direct SDK calls bypass residency/budget; separate vector DB unnecessary now.

## Validation and exit criteria
Provider conformance, local quality/latency, cost and canary tests.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
