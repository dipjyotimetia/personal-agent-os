# ADR-001 — Go modular monolith and role separation

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Choose one Go repository/image with API, worker and broker roles and independent supervisor.

## Alternatives and consequences
Microservices add operational load; one undifferentiated process cannot isolate credential authority.

## Validation and exit criteria
Verify role grants and separate process/network identities in G0.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
