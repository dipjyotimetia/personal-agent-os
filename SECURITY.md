# Security policy

## Supported status

Design-only baseline; no application release or vulnerability-fix SLA. No security certification. Do not expose services, attach real credentials or enable mutations based on this ZIP. Read [threat model](docs/architecture/threat-model.md) and [release gates](planning/release-gates.md).

## Reporting

Use the repository's private vulnerability reporting mechanism if enabled by the maintainer; otherwise contact the maintainer privately through an established verified channel. Do not post exploit payloads, credentials, private data, or live endpoints publicly. Maintainer must configure a verified private contact before public release; no invented email address. Include affected commit/spec IDs, impact, reproducible synthetic steps, expected vs observed evidence and suggested mitigation. Coordinate disclosure; do not test systems without authorization.

## Handling and scope

Keep payment, banking, employer and password-manager access disabled. Real provider writes and personal credentials prohibited in CI. Never disable a guard to pass a test. On suspected exposure halt, revoke tokens, isolate affected profile, preserve redacted evidence, rotate keys and follow [recovery runbook](docs/runbooks/recovery.md). Unknown remote effect must be reconciled, never blindly retried. This policy does not claim an operational incident response service.
