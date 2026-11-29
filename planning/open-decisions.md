# Open decisions and validation blockers

No owner decisions are fabricated. Defaults in the specifications are provisional; privileged scopes and gates require explicit approval.

| ID | Decision / blocker | Before |
|---|---|---|
| OD-01 | Verify supported Go, Temporal server/SDK, Postgres/pgvector, runsc/kernel, Chromium and actual host profile; no version assumed. | G0 |
| OD-02 | Exact off-host backup destination, key escrow, retention, recovery objectives and independent witness location; test restore. | G0 / production |
| OD-03 | Owner passkey devices, recovery path, stable HTTPS RP origin and session policy. | G1 |
| OD-04 | First hosted model/provider, pricing, API budget and retention, allowed data classes, local endpoint and embedding model/dimension; conformance and measured latency. | G1 |
| OD-05 | Exact allowed accounts/origins/operations, connector scopes and provider-specific idempotency/reconciliation. Never-list banking/employer/payment/password-manager remains excluded. | G4 |
| OD-06 | Whether authenticated browser is necessary; exact reviewed site recipe and actual enforcement. | Optional G4 |
| OD-07 | First channel, routine schedule/limits and actual 14-day observation. | G5 |
| OD-08 | Existing knowledge factory repo API/license/auth/publication compatibility, held-out fixture/eval calibration. | G6 |
| OD-09 | Stronger code threat model/microVM or multi-user; not initial scope. | New ADR |
| OD-10 | Project license, repo name/visibility, review private source links and personal design context before publishing. | Public release |

All Go interface sketches, DDL constraints, OpenAPI/RPC wire definitions and implementation tests require actual compilation/execution. Documentation CI is separate from application validation. No runtime benchmark, repository integration, penetration test or deployment has occurred.
