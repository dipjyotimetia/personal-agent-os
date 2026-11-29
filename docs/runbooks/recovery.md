# Planned operations runbook (implementation required)

This is a design runbook, not a working CLI. Actual commands and evidence are delivered in W0-04–06. Follow [PA-20](../../specs/PA-20.md) and [PA-06](../../specs/PA-06.md). No real external actions during isolated drills.

## Emergency halt
Authenticate host emergency CLI or restricted owner halt. Persist independent max generation and DB halt state; stop new claims/leases, cut proxies, terminate processes, cancel workflows, pause schedule dispatch/refresh/notifications. If DB unavailable supervisor local halt still holds. Record attempt IDs and evidence. Already-issued request may succeed; mark ambiguous unknown, never claim undone. Do not clear halt on startup.

## Daily backup
Acquire maintenance lock, block new dispatch, quiesce writers or proven coordinated physical snapshot, mark in-flight unknown as needed. Capture app + Temporal persistence/visibility and WAL if used, artifact/Git refs, config/images/schema, key IDs and audit anchor. Authenticated manifest, encrypt to off-host, separate escrow, verify contents and restore sample. Preserve last verified backup on failure. Release maintenance only if no new halt and policy permits. Browser profile reauth default.

## Restore drill / production restore
1. Isolate all external egress before startup; mock-only credentials in drill.
2. Verify manifest authentication, DB/schema/runtime, artifact/Git hashes, audit anchors and keys.
3. Compare independent authenticated witness; epoch > snapshot and witness, mutation false before workers. Missing/tampered witness => manual review, no mutation. Revoke old approvals/leases and stale mutating outbox; no catch-up. Apply deletion evidence or quarantine affected memory.
4. Reconcile post-cutoff effects via read-only observations after explicit read-only resume; report unknown and data loss. Never repeat old action. Re-enroll credentials and reset auth profiles.
5. Owner reviews report and separately enables mutation/schedules after health and evidence. Read-only resume does not restart refresh/notify/write. Measure RPO from cutoff and RTO from host-ready, provisional 24h/4h. Monthly drill and after upgrades.

## Unknown action
Read ledger, attempt, immutable digest and provider reference. Observe same account/operation read-only; record definitive effect/no effect/inconclusive. No blind retry; optional proven idempotency + fresh exact attempt approval only, disabled baseline. Compensation new authorized action. Escalate unresolved. Report confirmed/rejected/unknown independently of cancelled run.

## Upgrade / failure
Preflight backup and workflow replay, validate schema and compatible worker versions, staged health, rollback only if schema/history compatible else forward fix or fenced restore. Alerts disk, DB, Temporal, unknown count/age, backup, budget, policy, supervisor. Provider revoke local deny first, external revoke separately; key loss fails closed. Document actual commands and owner recovery contacts before production.
