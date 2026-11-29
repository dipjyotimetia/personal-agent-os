# W0-03 evidence index

Evidence for W0-03a-d (locally reviewed mock capabilities and broker, M04 action/approval transaction, synthetic challenge and owner decision fixtures, independent external-effect service and fault matrix). Synthetic data, synthetic mock capabilities and a loopback mock provider only; no real connector, credential, passkey, provider or notification. **This is slice evidence, not gate evidence: G0 remains blocked_pending_evidence, no gate is enabled, and every W0-03 criterion stays `pending` with `coverage: partial` in [traceability](../../planning/traceability.json).**

## Identity of the run

| Item | Value |
|---|---|
| Base commit | `4c80539f6606b4106c0b6dd6f438f24567a0e348` (W0-01 + W0-02 + W0-04 merged), branch `w0-03-broker-ledger` |
| Tree state | Base plus the uncommitted W0-03 changes listed in "Files" below; results apply to that tree. The W0-03 commit SHA is not yet known. |
| Date (UTC) | 2026-11-29 (final runs 12:25Z-12:29Z) |
| Host | Darwin 27.2.0 arm64 (macOS), Go `go1.27.4 darwin/arm64`, module `go 1.26.0` / `toolchain go1.27.4` |
| Docker server | 29.9.3, linux/arm64 VM |
| App PostgreSQL image | `pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa` |
| Temporal | `temporalio/server:1.32.2` + `temporalio/admin-tools:1.32.2` (digests as in [W0-02 evidence](../W0-02/README.md)), SDK v1.52.0 |
| Go dependencies | unchanged (`go.mod`/`go.sum` untouched; see [license inventory](../../docs/licensing/inventory.md)) |
| App schema | 00001-00003, **00005, 00006, 00007 (new, M04)**, 00008; 00004 unused |

## Commands and results (final tree)

| Command | Exit | Pass | Fail | Skip | Detail |
|---|---|---|---|---|---|
| `gofmt -l .` (`make fmt-check`) | 0 | — | — | — | empty |
| `make vet` (`go vet ./...`, `-tags=integration`, `GOOS=linux -tags=linux_isolation`) | 0 | — | — | — | |
| `go test -race -count=1 -json ./...` (= `make test`) | 0 | 159 | 0 | 0 | [unit-summary.md](unit-summary.md) |
| integration run 1: `go test -race -count=1 -tags=integration -json ./test/integration/...` | 0 | 74 | 0 | 0 | [integration-summary.md](integration-summary.md) |
| integration run 2: `make test-integration` | 0 | — | — | — | `ok ... test/integration 57.9s` |
| integration run 3: same as run 1 | 0 | 74 | 0 | 0 | [integration-summary-run2.md](integration-summary-run2.md) |
| `python3 scripts/validate_docs.py` | 0 | — | — | — | see final report |

Counts are test-level events including subtests (11 fault-matrix subtests). After every run `docker ps -a --filter name=pa-it` and `docker network ls --filter name=pa-it` were empty; the unrelated `akf-*`/other containers on the host were not touched. No mandatory test was skipped.

**Flakiness found and fixed (pre-existing W0-02 defect).** Before the fix, two of three full integration runs failed in `TestPA02_A03_ConcurrentStepCompletionCAS` ("BuildContext n returned a different context ref"). Reproduced on the unmodified base commit `4c80539` (2 failures in 25 runs of that test) in a temporary detached worktree, so it is not caused by W0-03. Root cause: `runtime.insertArtifact` used `INSERT INTO artifact_blobs ... ON CONFLICT (digest) DO NOTHING`, but `artifact_blobs.storage_key` is also UNIQUE (derived from the digest), so a concurrent insert of the same blob raised 23505 on `storage_key`. Forward fix: `ON CONFLICT DO NOTHING` (any unique conflict; storage_key is a function of the digest). After the fix the test passed 40/40 under `-count=40`, and the three full runs above passed. The same pattern in the new `capabilities` registry and test harness uses the fixed form.

## Files

- Migrations: `migrations/00005_m04_capabilities_actions.sql`, `00006_m04_approvals.sql`, `00007_m04_audit.sql`.
- New packages: `internal/canonical` (RFC 8785 subset v1, stdlib-only), `internal/outbox` (shared outbox insert), `internal/audit` (per-owner hash chain AppendTx + verifier), `internal/capabilities` (PA-05 registry), `internal/actionledger` (PA-06 ledger, claim, outcomes), `internal/approvals` (+ test fake `approvalstest`), `internal/reconciliation`, `internal/broker` (+ test fake `effecttest`: independent mock provider, adapter, mock credentials).
- Changed: `internal/contracts/envelope.go` (EventEnvelope moved from runtime, optional `subject_id`), `internal/runtime` (type alias, outbox via `internal/outbox`, dispatcher relays `action.approval_wakeup` as the approval-wakeup signal, `artifact_blobs` conflict fix), `internal/store` (`Beginner`, `Pool`, `InTx`, `IsNoRows`, `SQLState`), `internal/systemstate` (`LockShareTx`), `internal/archtest` (new packages, `internal/canonical` stdlib-only rule + negative controls), tests under `test/integration` (`broker_harness_test.go`, `broker_test.go`, `approvals_test.go`, `faults_test.go`, `broker_runtime_test.go`; `migrate_test.go`, `runtime_harness_test.go` updated).
- Docs: role grants, migration inventory/plan, licensing inventory, traceability, dependencies, phase-0 README, W0-03 status.

## Migrations (versions, tables, owner)

| Version | Owner | Tables / objects |
|---|---|---|
| 00005 | PA-05, PA-06 (+ PA-20 helper) | `capability_manifests`, `manifest_reviews`, `bot_capabilities`, `capability_leases`, `actions`, `action_attempts`, `reconciliation_observations`; `pa_fence_share()`, `pa_acting_as()`, `pa_target_shape_valid()`; `policy_decisions.capability_version`; deferred FKs policy_decisions/release_grants/bot_revisions; circular actions<->attempts/observations FKs (NOT VALID, VALIDATE) |
| 00006 | PA-07 | `approvals`, `webauthn_challenges`, `rules`, `drafts`, `draft_revisions`; circular attempts -> approvals FK and approvals -> challenges FK (NOT VALID, VALIDATE) |
| 00007 | PA-18 (audit subset) | `audit_log`, `audit_head` |

Ordering: fresh databases apply 1, 2, 3, 5, 6, 7, 8 (`TestW0_03_MigrationOrderFreshDB`); a database at 00008 without 00005-00007 is refused by Goose as "missing (out-of-order) migrations ... versions 5,6,7" (`TestW0_03_MigrationOrderMissingRefused`). PA-18 budget tables are deferred to W0-05 (no M04 FK or W0-03 logic needs them); see [migration inventory](../../docs/architecture/migration-inventory.md).

## Transaction design and lock order

- **Proposal (broker):** one transaction per step: fence `FOR SHARE` (`pa_fence_share()`), per-step advisory lock, committed-response check, then per proposal: strict decode -> `capabilities.Resolve` (binding, enabled, latest review approves the exact manifest digest, stored row recomputes to that digest, equals the locally reviewed catalog definition) -> exact target and account -> schema-parsed args -> attachments by owner artifact -> canonical action (`proposed`) -> approval request + `awaiting_approval` (or `authorized` for approval_floor none) -> audit + outbox; rejected proposals record a deny decision and create no action; a step marker (inbox) makes it idempotent.
- **Owner decision (API):** fence `FOR SHARE` -> action `FOR UPDATE` -> approval `FOR UPDATE` -> challenge `FOR UPDATE` -> passkey `FOR UPDATE` -> audit head -> outbox (`action.approval_wakeup`, IDs only).
- **Claim (broker, `actionledger.Claim`):** fence `FOR SHARE` (halted / mutations disabled => no claim) -> action `FOR UPDATE` (only `authorized`) -> expected digest + authorization revision -> stale fence / expiry / revalidation (manifest, policy, attachments) durably invalidate (cancelled/expired + approvals revoked, committed) -> approval `ConsumeTx` (exact action, revision, digest, fence, unexpired, CAS) -> action-bound lease -> attempt (`dispatching`) -> action CAS -> audit head -> outbox; committed before any network I/O.
- **Dispatch:** re-read canonical bytes (round-trip verified) -> claim -> re-read fence immediately before I/O -> verify the lease from the DB (bound to this action, unrevoked, unexpired, current fence) -> mock credential bound to (lease, provider key) -> record `external_request_started_at` -> exactly one adapter call (no retry, no redirects, bounded response) -> applied/rejected with evidence finish; everything else `unknown` with a reason.
- **Reconciliation:** read-only GET by provider key; effect => confirmed; absent => rejected only if the request never started or started longer than the settle window ago; inconclusive => stays unknown, `manual_review` after 3; contradictory evidence for a final action is recorded and audited, never applied; no re-send, no compensation.

## Requirement-to-test mapping (all pending, coverage partial)

| Criterion | Executed tests (file) | Main remaining gap |
|---|---|---|
| PA-05-A01, AUD-05-T1 | `TestPA05_A01_UnknownDriftDisabledForgedDenied`, `TestPA05_ManifestReviewPinnedAndImmutable`, `TestAUD05_T1_LeaseBoundToAction` (broker_test.go), `TestPA05_A01_ManifestDriftDetected` (unit) | real connector discovery drift; spoofed RPC peer |
| PA-05-A02 | `TestPA05_A02_LocalSideEffectNotDowngradable` (unit), DB CHECK in `TestPA05_ManifestReviewPinnedAndImmutable` | real remote readOnly annotation (PA-10) |
| PA-05-A03 | `TestPA05_A03_HaltAndMutationDisabledBlockClaim`, `TestPA05_A03_PA20_A02_HaltBetweenClaimAndSend`, `TestPA06_FenceLockSerializesHalt` | gate evaluation at dispatch; witness |
| PA-05-A04 | none | sink/reader scope/child escalation (W0-05, PA-15) |
| PA-05-A05 | `TestPA06_A03_HundredConcurrentClaimsOneAttempt` (100 dispatches: 1 confirmed, 99 CONFLICT, 1 effect), fault matrix | separate processes |
| PA-05-A06 | `TestPA05_A06_AUD05_RoleSeparationM04`, `TestPA05_CredentialNeverFormatted` | RPC transport authentication |
| PA-05-A07 | `TestPA05_A07_ArgsStrictAndBounded`, adapter oversize/malformed classification | real result schemas |
| PA-06-A01, A02, AUD-06-T1 | `TestAUD06_T1_PA06_A01_A02_FaultMatrixIndependentCount` (11 cases) | OS-level kill; Temporal reconciliation workflow |
| PA-06-A03 | `TestPA06_A03_HundredConcurrentClaimsOneAttempt` (also 100 ledger claims: 1 win, 99 CONFLICT), `TestPA06_A03_StaleAttemptCannotOverwriteEvidence` | multi-process |
| PA-06-A04 | `TestPA06_A04_TimeoutNoSecondSendRetryDisabled`, state machine unit tests | verified idempotent retry path (disabled by design) |
| PA-06-A05 | `TestPA06_A05_DigestCoversEveryBoundField`, `TestPA06_CanonicalRoundTripAndTamper`, `TestPA06_A05_ChangedDigestFenceExpiryPolicyDenied` | remote precondition check; attachment bytes |
| PA-06-A06 | none | restore beyond backup cutoff (W0-06) |
| PA-06-A07 | `TestPA06_A07_RejectedDistinctUnknownManualReview` | UI |
| PA-07-A01 | `TestPA07_A01_ChallengeReplayOriginRPSessionUV` | real WebAuthn (G1) |
| PA-07-A02 | `TestPA07_A02_ConcurrentApproveDenyConsume` | multi-process |
| PA-07-A03 | `TestPA06_A05_ChangedDigestFenceExpiryPolicyDenied`, `TestPA05_A03_HaltAndMutationDisabledBlockClaim`, `TestPA07_A06_HaltRestoreRevokesApprovals` | draft edit workflow |
| PA-07-A04 | `TestPA07_A04_InjectedOutputCannotApprove` | linked chat channel |
| PA-07-A05 | `TestPA07_A05_ExpiryWakesNoReopen`, `TestPA02_PA07_A05_RuntimeWakeupReadsRealLedger` (real Temporal) | expiry wakeup through runtime |
| PA-07-A06 | `TestPA07_A06_HaltRestoreRevokesApprovals` | UI, restore tooling |
| PA-07-A07 | fault matrix, runtime test | real provider |
| AUD-07-T1 | `TestAUD07_T1_LoginChallengeCannotApprove`, approval/claim tests above | internal privileged action domain CAS |
| Supporting: PA-10-A05, PA-19-A02, PA-20-A02, PA-18-A06, PA-02-A03, PA-01-A01 | see traceability notes | as stated there |

## Negative controls

- `TestPA06_FenceLockNegativeControl`: a plain fence SELECT does not block a halt (so the FOR SHARE lock test can fail).
- `TestPA06_SettleWindowNegativeControl`: with an unsafe ~zero settle window the reconciler records `rejected` for an effect that then lands (independent count 1) — the guard is required and the test detects its absence.
- `TestPA19_A02_NonIdempotentProviderNegativeControl`: the independent recorder counts a blind duplicate send as 2 effects (it does not dedupe), so a broker retry bug would fail the fault matrix.
- `TestPA06_StateMachineNegativeControl`: a planted `unknown -> dispatching` edge is detected.
- `TestAUD01_T1_ImportDAGNegativeControl`: extended with `internal/canonical` non-stdlib dependency and a production package depending on `effecttest`.
- DB defence in depth: `retry_authorized` rejected by trigger (23000) and, with triggers bypassed, by CHECK `actions_retry_disabled` (23514).

## Blocked, failed, skipped

- Failed: none in the final runs (the pre-existing W0-02 flake above was fixed forward). Skipped: none.
- Not demonstrated: Linux amd64/CI execution; separate worker/broker/API processes and the RPC boundary (in-process wiring); OS-level kills (checkpoints abort `Dispatch`); broker dispatch as a Temporal activity (`broker-activity-v1`); real WebAuthn; PA-05-A04 and PA-06-A06 (no tests).

## Residual risks

- **Settle window:** "no effect" from the provider is accepted as definitive only after the settle window (default 1 minute); it must exceed the provider's maximum in-flight/acceptance delay. The negative control shows a wrong `rejected` if it is too small. A real provider needs a documented observation contract before G4.
- Synthetic WebAuthn subset: client data / authenticator data checks are local code; the signature verifier is a test fake (no production verifier exists; `approvals.New` fails closed without one). Real browsers add client-data members that the strict decoder currently rejects; G1 must adopt a vetted library.
- Args are stored inline in the canonical action (DB is the content store for actions until PA-17 blobs); they are personal data under owner-scoped grants, never in workflow history (`TestPA02_PA07_A05_RuntimeWakeupReadsRealLedger` scans history).
- Audit chain is tamper-evident only with an off-host anchor (W0-05c); the DB cannot recompute row hashes.
- `ProposalSource` has no production implementation (needs PA-17 blob storage); the runtime fails closed (PersistProposals errors) without it.
- Budget tables of the M04 stage are deferred to W0-05; no paid call exists in W0-03.
- Drift detection relies on the code-side catalog; a compromised broker binary is out of scope (threat model).

## Rollback or forward recovery

Disposable test databases only. Rollback = revert the W0-03 change set and drop the dev-only M04 tables via the guarded Down sections (they refuse when data exists). With live data: forward fix or fenced restore; never a blind down; ledger/audit history must be preserved. The runtime `artifact_blobs` conflict fix is a forward fix of W0-02 and is history-compatible (no workflow code change; replay fixtures pass). Gate state unchanged.

## Next eligible task

W0-05 (integrate information flow, budget, audit and kill switch) once the owner accepts W0-02, W0-03 and W0-04. Not started here.
