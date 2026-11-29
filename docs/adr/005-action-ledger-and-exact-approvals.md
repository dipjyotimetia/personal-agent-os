# ADR-005 — Action ledger and exact approvals

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Immutable action, attempt authorization revision, atomic consume/claim, unknown reconciliation; retry off by default.

## Alternatives and consequences
No external exactly-once guarantee from Temporal/DB; blind retry unsafe.

## Validation and exit criteria
Independent mock commit-then-timeout, concurrency, challenge replay and restore.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
