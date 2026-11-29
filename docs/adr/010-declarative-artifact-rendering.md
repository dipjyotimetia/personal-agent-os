# ADR-010 — Declarative artifact rendering

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Private sanitized Markdown/JSON AST, no raw MDX/JS, immutable owner-scoped refs.

## Alternatives and consequences
Executable model-generated UI and remote beacons create security risk.

## Validation and exit criteria
XSS/traversal/GC race/download tests, reviewed public sharing if ever proposed.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
