# ADR-002 — Temporal as sole durable workflow engine

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Use supported self-hosted Temporal + separate PostgreSQL persistence/visibility, no River.

## Alternatives and consequences
River needs a custom durable state machine; Temporal adds ops cost but native timers, signals, child runs and replay.

## Validation and exit criteria
G0 production compatibility, replay, Continue-As-New, resources and restore. If rejected, new ADR before replacing, not both.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
