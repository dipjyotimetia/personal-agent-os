# ADR-008 — Single host and independent recovery

**Status:** Proposed — V3 v1.1 design baseline; implementation validation and owner decisions outstanding.

## Decision
Compose/systemd/Tailscale, coordinated encrypted off-host backup, independent restore witness.

## Alternatives and consequences
Kubernetes/HA unnecessary for personal MVP; host loss accepted, recovery required.

## Validation and exit criteria
Actual isolated restore, RPO/RTO and resource profile, owner backup destination and escrow.

## Change control
Use a new ADR, update affected PA contracts and invalidate applicable gate evidence. No silent fallback or policy weakening. See [shared contracts](../architecture/contracts.md).
