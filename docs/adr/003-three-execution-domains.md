# ADR-003 — Three execution domains

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Controlled public retrieval, offline disposable code, optional restricted authenticated browser; host supervisor and actual firewall.

## Alternatives and consequences
Shared actor sandbox and proxy-only isolation expose credentials. MicroVM stronger but deferred.

## Validation and exit criteria
Actual Linux request/network bypass, runsc Chromium, TTL and quotas. If enforcement fails use fetch/offline render or block.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
