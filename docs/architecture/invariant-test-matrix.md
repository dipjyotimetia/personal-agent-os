# Invariant test matrix (PA-01-A05)

**Status: partial. PA-01-A05 stays `pending`.** This matrix maps INV-01 to INV-12 ([shared contracts](contracts.md)) to the tests that exist today, names the work items and acceptance IDs that must close each gap, and records residual risks. It claims no coverage that cannot be pointed to by test name. Source code and tests are authoritative. Machine-readable form: [planning/invariants.json](../../planning/invariants.json), guarded by `internal/archtest/invariants_test.go` (`TestPA01_A05_InvariantMapIsComplete`, `TestPA01_A05_InvariantMapNegativeControl`), which checks that all twelve invariants appear exactly once, that every listed test function exists in the named file, that every planned acceptance ID exists in [traceability.json](../../planning/traceability.json) and that this document mentions every mapped test.

How to read it. `covered-partial` means executed tests demonstrate part of the invariant statement and the remaining gap is named. `not-yet-implemented` means no test demonstrates the invariant; adjacent fragments are listed separately as related tests and do not count. `environment-blocked` would mean the evidence needs an unavailable environment; no invariant is wholly in that state, the environmental limits below attach to otherwise partially covered invariants (INV-02, INV-10). This matrix does not enable any gate; G0 remains blocked pending evidence ([release gates](../../planning/release-gates.md)).

## Summary

| Invariant | Status | Mapped tests | Planned acceptance IDs (to close the gap) | Planned work |
|---|---|---|---|---|
| INV-01 | covered-partial | 8 | PA-05-A01, PA-05-A02, PA-05-A04, AUD-05-T1, PA-10-A03, PA-13-A01, PA-15-A01 | W0-03a (typed mock capabilities), W0-05a; PA-10/13/15 at G2-G5 |
| INV-02 | covered-partial | 9 | PA-08-A07, PA-09-A01, PA-09-A02, PA-09-A03, PA-09-A05, PA-04-A03, PA-23-A05 | PA-23 production host run (blocks G0 for W0-04); PA-09 authenticated browser at G4; PA-08-A07 browser at G2/G4 |
| INV-03 | covered-partial | 10 | PA-04-A02, PA-04-A03, PA-04-A04, AUD-04-T1, PA-03-A01, PA-17-A07, PA-12-A01, PA-18-A05 | W0-05a (label joins, scoped refs and sinks); G1 local-only canary (PA-03-A01) |
| INV-04 | covered-partial | 7 | PA-05-A01, PA-05-A03, PA-05-A05, AUD-05-T1, PA-06-A05, PA-07-A03, PA-16-A04 | W0-03a/b (broker lease dispatch, M04 action claim), W0-05d |
| INV-05 | covered-partial | 4 | PA-06-A01, PA-06-A02, PA-06-A03, PA-06-A04, AUD-06-T1, PA-03-A05, PA-10-A05 | W0-03d (independent external-effect service and fault matrix); PA-03 at G1 |
| INV-06 | not-yet-implemented | 0 | PA-06-A03, PA-06-A05, PA-07-A01, PA-07-A02, PA-07-A03, PA-07-A05, AUD-07-T1, PA-20-A04 | W0-03b (M04 approval/action transaction), W0-03c (challenge and owner decision fixtures) |
| INV-07 | covered-partial | 7 | PA-11-A01, PA-11-A05, PA-03-A06, PA-04-A04, PA-09-A05, PA-16-A06, PA-18-A05, PA-17-A03 | W0-03 (mock credentials and broker role), W0-05a/c (sinks, safe telemetry); PA-11 secret store at G1/G4 |
| INV-08 | covered-partial | 4 | PA-15-A01, PA-15-A03, PA-15-A05, PA-15-A06, AUD-15-T1, PA-14-A06, PA-04-A02 | PA-15 delegation at G5 (no W0 slice); W0-05a/b supply label and budget primitives |
| INV-09 | covered-partial | 3 | PA-13-A01, PA-13-A02, PA-13-A04, AUD-13-T1, PA-21-A04, PA-17-A05, PA-22-A04 | PA-13/21/22 at G3 (reviewed skill and policy publication); no W0 slice |
| INV-10 | covered-partial | 11 | PA-20-A01, PA-20-A02, PA-20-A05, PA-20-A07, AUD-20-T1, PA-05-A03, PA-07-A06, PA-23-A07 | W0-05d (independent halt: DB plus local witness), W0-06a/b (backup manifest, witness, isolated restore) |
| INV-11 | not-yet-implemented | 0 | PA-18-A01, PA-18-A02, PA-18-A03, PA-18-A04, AUD-18-T1, PA-03-A04, PA-03-A05, PA-15-A03 | W0-05b (integer micro-USD reserve, parent earmark, unknown held, global slot) |
| INV-12 | not-yet-implemented | 0 | PA-06-A07, PA-07-A07, PA-16-A04, PA-18-A06, PA-20-A02, PA-02-A04 | W0-03b/d (action ledger states, independent effect recorder), W0-05c (audit chain) |

Counts: 9 covered-partial, 3 not-yet-implemented, 0 environment-blocked. No invariant is fully covered.

## Test provenance

- **Unit tests** (plain `go test -race -count=1 ./...`): everything under `internal/...` and `cmd/...`.
- **Integration tests** (`test/integration/`, build tag `integration`, real PostgreSQL and, for the runtime tests, a production-shaped Temporal server in Docker; `make test-integration`): recorded in [W0-01](../../evidence/W0-01/README.md), [W0-02](../../evidence/W0-02/README.md) and [W0-04](../../evidence/W0-04/README.md) evidence.
- **Isolation tests** (`test/isolation/`, Linux, privileged Docker with runsc; `make test-isolation`): recorded in [W0-04](../../evidence/W0-04/README.md) evidence. Nested dev-VM evidence only, not a PA-23 host run.
- Evidence is bound to the commit and tree it names; any relevant change invalidates it. The guard test proves only that a listed test function exists, not that it passed; pass or fail evidence comes from the commands recorded in the evidence READMEs and the PA-01-A05 note in `planning/traceability.json`.

## INV-01

> Model, tool, child, persona and skill cannot widen authority.

- **Status:** covered-partial
- **Owning specs:** [PA-01](../../specs/PA-01.md), [PA-04](../../specs/PA-04.md), [PA-05](../../specs/PA-05.md), [PA-10](../../specs/PA-10.md), [PA-13](../../specs/PA-13.md), [PA-15](../../specs/PA-15.md), [PA-22](../../specs/PA-22.md)
- **What is demonstrated:** Only the reference authorizer and shared types: a model-supplied principal cannot be decoded and is denied, deny dominates ask and allow, scopes only narrow, derived labels never gain authority, and the supervisor RPC cannot be asked for a wider image, mount or privilege.
- **Gap:** No capability manifest, lease-checked dispatcher, remote-annotation handling, child delegation or skill/persona code exists, so widening through those paths is not tested.
- **Planned work:** W0-03a (typed mock capabilities), W0-05a; PA-10/13/15 at G2-G5
- **Planned acceptance IDs:** PA-05-A01, PA-05-A02, PA-05-A04, AUD-05-T1, PA-10-A03, PA-13-A01, PA-15-A01
- **Residual risk:** A model-influenced path that bypasses the authorizer (a future dispatcher that does not call Decide) is not detectable by any current test; the import-DAG guard only constrains package edges. Skills, personas and children (PA-13/15) are not implemented.

Mapped tests (file::name):

- `internal/contracts/decode_test.go::TestPA01_A02_ForgedAdminPrincipalNotDecodable`
- `internal/policy/authorizer_test.go::TestPA01_A02_ForgedPrincipalDenied`
- `internal/policy/authorizer_test.go::TestPA01_A01_DenyTable`
- `internal/policy/combine_test.go::TestPA01_A01_DenyDominanceExhaustive`
- `internal/contracts/labels_test.go::TestPA04_DeriveNeverGainsAuthority`
- `internal/contracts/types_test.go::TestPA15_ScopeIntersect`
- `internal/sandbox/spec_test.go::TestPA08_A03_SpecHasNoPrivilegeOrHostAccess`
- `internal/sandbox/spec_test.go::TestPA08_A03_RPCRejectsArbitraryImageMountPrivilege`

## INV-02

> Public research, offline code and authenticated browser are isolated; no private credentials in research or code; no general shell in the authenticated browser.

- **Status:** covered-partial
- **Owning specs:** [PA-01](../../specs/PA-01.md), [PA-04](../../specs/PA-04.md), [PA-05](../../specs/PA-05.md), [PA-08](../../specs/PA-08.md), [PA-09](../../specs/PA-09.md), [PA-11](../../specs/PA-11.md), [PA-15](../../specs/PA-15.md)
- **What is demonstrated:** The offline code sandbox is created without a network, research gets a separate network reaching only a restricted egress proxy, and the real Linux probes plus a nftables-removal negative control show that the firewall (not the probe) denies lateral access. The isolation tests ran in a nested gVisor dev VM only (see evidence/W0-04).
- **Gap:** No credential, authenticated browser, recipe or takeover code exists (PA-09, PA-11). Chromium under runsc is not available (PA-08-A07 blocked). The isolation tests have not been repeated on the PA-23 production host.
- **Planned work:** PA-23 production host run (blocks G0 for W0-04); PA-09 authenticated browser at G4; PA-08-A07 browser at G2/G4
- **Planned acceptance IDs:** PA-08-A07, PA-09-A01, PA-09-A02, PA-09-A03, PA-09-A05, PA-04-A03, PA-23-A05
- **Blockers:**
  - ENV: PA-23 production Linux target host not available; INV-02 isolation evidence is a nested Docker Desktop linuxkit VM with runsc systrap only (evidence/W0-04/README.md)
  - ENV: no Chromium/Playwright under runsc, PA-08-A07 blocked
  - SCOPE: PA-09 authenticated browser and PA-11 credential broker not implemented
- **Residual risk:** gVisor is not VM-equivalent isolation; a sentry or host kernel escape bypasses every control. The egress proxy currently runs inside the root supervisor process (cmd/egressd split pending). A public GET can have effects; there is no path allowlist. Host or root compromise is outside the model.

Mapped tests (file::name):

- `internal/sandbox/spec_test.go::TestPA08_A02_OfflineFromCreationSpec`
- `internal/sandbox/supervisor_test.go::TestPA08_A02_ResearchGetsIsolatedNetworkCodeNever`
- `internal/sandbox/egress/proxy_test.go::TestAUD08_T1_ConnectTunnelDenied`
- `internal/sandbox/egress/proxy_test.go::TestAUD08_T1_ProxyEnvironmentIgnored`
- `internal/sandbox/egress/proxy_test.go::TestPA08_A01_PrivateDestinationsDenied`
- `internal/sandbox/egress/proxy_test.go::TestPA08_A01_DNSRebindingPinned`
- `test/isolation/isolation_test.go::TestPA08_A02_OfflineSandboxHasNoEgress`
- `test/isolation/isolation_test.go::TestPA08_A01_ResearchOnlyThroughProxy`
- `test/isolation/isolation_test.go::TestPA08_A06_WorkspaceEscapesReal`

## INV-03

> Independent integrity, confidentiality and residency labels and provenance propagate; a missing label denies transfer.

- **Status:** covered-partial
- **Owning specs:** [PA-01](../../specs/PA-01.md), [PA-03](../../specs/PA-03.md), [PA-04](../../specs/PA-04.md), [PA-08](../../specs/PA-08.md), [PA-12](../../specs/PA-12.md), [PA-13](../../specs/PA-13.md), [PA-15](../../specs/PA-15.md), [PA-17](../../specs/PA-17.md), [PA-18](../../specs/PA-18.md), [PA-21](../../specs/PA-21.md), [PA-22](../../specs/PA-22.md)
- **What is demonstrated:** The label lattice join (exhaustive, associative, quick-check), strict enum and label validation, DB CHECK parity for label values (including a release grant of restricted data being rejected), unknown-label denial in the reference authorizer and label propagation on sandbox exports.
- **Gap:** No sink-side enforcement: no model gateway, notification, trace, URL, MCP or public-reader sink checks exist, so no local-only canary has been run against a sink. No provenance DAG service and no cycle or forged-ref test (AUD-04-T1).
- **Planned work:** W0-05a (label joins, scoped refs and sinks); G1 local-only canary (PA-03-A01)
- **Planned acceptance IDs:** PA-04-A02, PA-04-A03, PA-04-A04, AUD-04-T1, PA-03-A01, PA-17-A07, PA-12-A01, PA-18-A05
- **Residual risk:** Labels are only as good as their producers: until the context and sink code exists, mislabeling or label loss at a producer is untested. The join is proved on the type, not at any real sink.

Mapped tests (file::name):

- `internal/contracts/labels_test.go::TestPA04_A01_JoinExhaustiveProperties`
- `internal/contracts/labels_test.go::TestPA04_A01_JoinAssociative`
- `internal/contracts/labels_test.go::TestPA04_A01_JoinSourceUnionSortedDedup`
- `internal/contracts/labels_test.go::TestPA04_A01_JoinQuick`
- `internal/contracts/labels_test.go::TestPA01_A01_UnknownLabelDenied`
- `internal/policy/authorizer_test.go::TestPA01_A01_UnknownLabelDenied`
- `internal/policy/authorizer_test.go::TestPA04_LabelsBoundToRule`
- `internal/sandbox/workspace_test.go::TestPA08_A06_ExportLabelsAndCap`
- `test/integration/constraints_test.go::TestAUD01_T1_NegativeConstraints`
- `test/integration/constraints_test.go::TestPA01_A01_DBEnumParity`

## INV-04

> Every mutation, sensitive disclosure or privileged config is typed and locally authorized at dispatch.

- **Status:** covered-partial
- **Owning specs:** [PA-01](../../specs/PA-01.md), [PA-02](../../specs/PA-02.md), [PA-05](../../specs/PA-05.md), [PA-06](../../specs/PA-06.md), [PA-07](../../specs/PA-07.md), [PA-09](../../specs/PA-09.md), [PA-10](../../specs/PA-10.md), [PA-14](../../specs/PA-14.md), [PA-16](../../specs/PA-16.md)
- **What is demonstrated:** The reference authorizer denies on unavailable policy, disabled or permanent gate, unknown target and read-only resume; DB constraints refuse enabling permanent gates; the root run dispatcher refuses halted, stale-fence and forged child starts.
- **Gap:** There is no broker or action dispatcher, so no mutation reaches a typed, locally authorized dispatch point yet; the dispatcher covered is the run-start outbox only.
- **Planned work:** W0-03a/b (broker lease dispatch, M04 action claim), W0-05d
- **Planned acceptance IDs:** PA-05-A01, PA-05-A03, PA-05-A05, AUD-05-T1, PA-06-A05, PA-07-A03, PA-16-A04
- **Residual risk:** Until the broker is the sole dispatch role (PA-05, AUD-05-T1) nothing proves that every mutation passes Decide at dispatch.

Mapped tests (file::name):

- `internal/policy/authorizer_test.go::TestPA01_A01_MutationDisabledAfterReadOnlyResume`
- `internal/policy/authorizer_test.go::TestPA01_A03_UnavailablePolicyDenied`
- `internal/policy/authorizer_test.go::TestPA01_A03_DisabledGateDenied`
- `internal/policy/authorizer_test.go::TestPA01_A03_PermanentGatesNeverEnable`
- `internal/contracts/types_test.go::TestPA01_A01_UnknownTargetRejected`
- `test/integration/constraints_test.go::TestPA01_PermanentGatesCannotBeEnabled`
- `test/integration/runtime_test.go::TestPA02_DispatchFenceAndChildRules`

## INV-05

> No blind retry of unknown external effect; external idempotency only from provider-specific evidence.

- **Status:** covered-partial
- **Owning specs:** [PA-02](../../specs/PA-02.md), [PA-03](../../specs/PA-03.md), [PA-06](../../specs/PA-06.md), [PA-10](../../specs/PA-10.md), [PA-20](../../specs/PA-20.md)
- **What is demonstrated:** Only for the mock model call step: a claimed-but-uncommitted attempt becomes waiting_reconciliation, the mock model is called once, the unknown step row is never rewritten, a committed response is reused after a crash, and cancel does not retry the unknown.
- **Gap:** No external-effect action ledger, no independent effect counter, no crash-checkpoint matrix and no provider idempotency evidence; the claim is demonstrated for a model call, not for an external mutation.
- **Planned work:** W0-03d (independent external-effect service and fault matrix); PA-03 at G1
- **Planned acceptance IDs:** PA-06-A01, PA-06-A02, PA-06-A03, PA-06-A04, AUD-06-T1, PA-03-A05, PA-10-A05
- **Residual risk:** A paid model call and an external mutation have different recovery rules; the model-step evidence does not show no-blind-retry for mutations. Remote commit followed by disconnect is untested.

Mapped tests (file::name):

- `test/integration/runtime_test.go::TestPA02_A02_UnknownAttemptNotResent`
- `internal/runtime/workflow_test.go::TestPA02_A04_CancelWaitingReconciliationUnknownNotRetried`
- `test/integration/runtime_test.go::TestPA02_A02_CrashAfterResponseCommitBeforeAck`
- `test/integration/runtime_test.go::TestPA02_A03_ConcurrentStepCompletionCAS`

## INV-06

> Exact immutable single-attempt authorization, expiry and current preconditions/fence.

- **Status:** not-yet-implemented
- **Owning specs:** [PA-05](../../specs/PA-05.md), [PA-06](../../specs/PA-06.md), [PA-07](../../specs/PA-07.md), [PA-16](../../specs/PA-16.md), [PA-17](../../specs/PA-17.md), [PA-20](../../specs/PA-20.md)
- **What is demonstrated:** Nothing demonstrates the invariant. Related fragments only: capability-lease expiry and stale-fence logic in the contract type, workflow approval-signal ordering and timer expiry for the workflow barrier, and the single-use release-grant plus immutability triggers in the DB. None of these is an approval or an action authorization.
- **Gap:** No approval, challenge, action claim or attempt table or code exists (M04 is not written). Atomic approval consume plus claim, replay, changed-argument and concurrent-consume denial are all untested.
- **Planned work:** W0-03b (M04 approval/action transaction), W0-03c (challenge and owner decision fixtures)
- **Planned acceptance IDs:** PA-06-A03, PA-06-A05, PA-07-A01, PA-07-A02, PA-07-A03, PA-07-A05, AUD-07-T1, PA-20-A04
- **Residual risk:** Approval replay and time-of-check/time-of-use gaps are the central confused-deputy risk and have no evidence yet. Approval and authorization revision must stay distinct; that distinction is not yet enforced anywhere.

Mapped tests: none.

Related fragments (not counted as coverage):

- `internal/contracts/types_test.go::TestCapabilityLease`
- `internal/contracts/types_test.go::TestPA01_A01_StaleFence`
- `internal/runtime/workflow_test.go::TestPA02_A03_DecidedBeforeBarrierAndTimerExpiry`
- `internal/runtime/workflow_test.go::TestPA02_A03_DuplicateAndOutOfOrderSignalsAdvanceOnce`
- `test/integration/grants_test.go::TestPA01_A04_ImmutableRowsProtected`

## INV-07

> Credentials are never model-visible; protected data obey sink and residency rules.

- **Status:** covered-partial
- **Owning specs:** [PA-03](../../specs/PA-03.md), [PA-04](../../specs/PA-04.md), [PA-05](../../specs/PA-05.md), [PA-08](../../specs/PA-08.md), [PA-09](../../specs/PA-09.md), [PA-10](../../specs/PA-10.md), [PA-11](../../specs/PA-11.md), [PA-12](../../specs/PA-12.md), [PA-16](../../specs/PA-16.md), [PA-17](../../specs/PA-17.md), [PA-18](../../specs/PA-18.md), [PA-20](../../specs/PA-20.md), [PA-21](../../specs/PA-21.md)
- **What is demonstrated:** DB role grants deny worker, broker and supervisor reads of passkey and session secrets and any DDL; Temporal history carries IDs, refs and status only; decode errors do not echo payloads; the repository fixture scan (with a negative control) keeps secret-like strings out of test and evidence files.
- **Gap:** No secret-version table, credential broker, model gateway, notification or telemetry code exists, so there is no canary test showing absence of credentials or local-only data at any sink.
- **Planned work:** W0-03 (mock credentials and broker role), W0-05a/c (sinks, safe telemetry); PA-11 secret store at G1/G4
- **Planned acceptance IDs:** PA-11-A01, PA-11-A05, PA-03-A06, PA-04-A04, PA-09-A05, PA-16-A06, PA-18-A05, PA-17-A03
- **Residual risk:** Worker secret-read coverage is limited to M01-M03 tables. Prompt, trace, log, URL and notification leakage is untested because those sinks do not exist. A compromised host or root can read process memory and keys.

Mapped tests (file::name):

- `test/integration/grants_test.go::TestPA01_A04_WorkerSecretReadsDenied`
- `test/integration/grants_test.go::TestPA01_A04_RuntimeDDLDenied`
- `test/integration/runtime_test.go::TestPA02_A06_HistoryHasNoContent`
- `internal/contracts/decode_test.go::TestAUD01_T1_DecodeStrictErrorsLeakNoPayload`
- `internal/archtest/fixtures_test.go::TestAUD01_T1_SyntheticFixturesOnly`
- `internal/archtest/fixtures_test.go::TestAUD01_T1_FixtureScanNegativeControl`
- `internal/sandbox/egress/proxy_test.go::TestAUD08_T1_ProxyEnvironmentIgnored`

## INV-08

> Delegation narrows scope, deadline and budget; results cannot grant authority.

- **Status:** covered-partial
- **Owning specs:** [PA-02](../../specs/PA-02.md), [PA-04](../../specs/PA-04.md), [PA-14](../../specs/PA-14.md), [PA-15](../../specs/PA-15.md), [PA-22](../../specs/PA-22.md)
- **What is demonstrated:** Scope intersection is monotone and an empty intersection denies, sandbox quotas can only be narrowed, and the dispatcher never starts a child run from a root outbox event.
- **Gap:** No child workflow, persona, delegation edge, child budget earmark or result-taint code exists.
- **Planned work:** PA-15 delegation at G5 (no W0 slice); W0-05a/b supply label and budget primitives
- **Planned acceptance IDs:** PA-15-A01, PA-15-A03, PA-15-A05, PA-15-A06, AUD-15-T1, PA-14-A06, PA-04-A02
- **Residual risk:** Depth, count, deadline and budget narrowing and the exactly-one-child recovery are untested; child results could be treated as authority by future code until PA-15 tests exist.

Mapped tests (file::name):

- `internal/contracts/types_test.go::TestPA15_ScopeIntersect`
- `internal/contracts/types_test.go::TestAUD01_T1_InvalidScopeRejected`
- `internal/sandbox/supervisor_test.go::TestPA08_A03_QuotaOnlyNarrows`
- `test/integration/runtime_test.go::TestPA02_DispatchFenceAndChildRules`

## INV-09

> Only reviewed, immutable revisions become active instructions, skills or policy.

- **Status:** covered-partial
- **Owning specs:** [PA-01](../../specs/PA-01.md), [PA-12](../../specs/PA-12.md), [PA-13](../../specs/PA-13.md), [PA-17](../../specs/PA-17.md), [PA-21](../../specs/PA-21.md), [PA-22](../../specs/PA-22.md)
- **What is demonstrated:** Policy revisions: one active revision per owner under concurrent activation on real PostgreSQL, and an unavailable policy denies. Bot-revision data scope and artifact label rows are immutable (column grants plus triggers, even for the table owner).
- **Gap:** No skill, instruction or knowledge publication code, Git head handling or review workflow exists. Immutability of the policy revision body is a spec constraint that no listed test asserts.
- **Planned work:** PA-13/21/22 at G3 (reviewed skill and policy publication); no W0 slice
- **Planned acceptance IDs:** PA-13-A01, PA-13-A02, PA-13-A04, AUD-13-T1, PA-21-A04, PA-17-A05, PA-22-A04
- **Residual risk:** Skill publication, Git/DB crash reconciliation and revocation are untested; only the policy-activation CAS and a few immutability primitives exist.

Mapped tests (file::name):

- `test/integration/constraints_test.go::TestPA01_A03_OneActivePolicyRevision`
- `test/integration/grants_test.go::TestPA01_A04_ImmutableRowsProtected`
- `internal/policy/authorizer_test.go::TestPA01_A03_UnavailablePolicyDenied`

## INV-10

> Halt and restore are checked at dispatch; startup is safe; independent witness; no replay of old mutations.

- **Status:** covered-partial
- **Owning specs:** [PA-01](../../specs/PA-01.md), [PA-02](../../specs/PA-02.md), [PA-05](../../specs/PA-05.md), [PA-06](../../specs/PA-06.md), [PA-07](../../specs/PA-07.md), [PA-08](../../specs/PA-08.md), [PA-11](../../specs/PA-11.md), [PA-14](../../specs/PA-14.md), [PA-16](../../specs/PA-16.md), [PA-20](../../specs/PA-20.md)
- **What is demonstrated:** The system fence starts halted, the authorizer and run dispatcher deny on a halted or stale fence, a halt pauses workflows and only an open fence resumes them, the supervisor stops all sandboxes without the DB and a local hard TTL stops orphans (nested-VM isolation run).
- **Gap:** No independent witness, restore, outbox quarantine on restore, startup-safe verification, broker recheck or approval invalidation exists; halt coverage is DB fence plus supervisor-local only.
- **Planned work:** W0-05d (independent halt: DB plus local witness), W0-06a/b (backup manifest, witness, isolated restore)
- **Planned acceptance IDs:** PA-20-A01, PA-20-A02, PA-20-A05, PA-20-A07, AUD-20-T1, PA-05-A03, PA-07-A06, PA-23-A07
- **Blockers:**
  - ENV: supervisor halt/TTL isolation tests are nested dev-VM evidence; PA-23 production host and systemd restart policy not available
  - SCOPE: independent witness and restore drill (PA-20) not implemented
- **Residual risk:** A compromised host can delete the local witness; an off-host anchor is itself a protection target. Restore replay of old mutations is not testable until M04 and the witness exist.

Mapped tests (file::name):

- `test/integration/constraints_test.go::TestPA20_InitialFenceHalted`
- `internal/policy/authorizer_test.go::TestPA01_A01_InitialFenceHaltedDenies`
- `internal/policy/authorizer_test.go::TestPA01_A01_StaleFenceDenied`
- `test/integration/runtime_test.go::TestPA02_A04_HaltPausesThenCancelOrResume`
- `test/integration/runtime_test.go::TestPA02_DispatchFenceAndChildRules`
- `test/integration/runtime_test.go::TestPA02_A06_DBOutageFailsClosed`
- `internal/runtime/workflow_test.go::TestPA02_HaltedPausesAndResumesOnlyWhenFenceOpen`
- `internal/sandbox/supervisor_test.go::TestPA08_A05_HaltStopsAllWithoutDB`
- `internal/sandbox/supervisor_test.go::TestPA08_A05_NoNewLeaseOnDBFailure`
- `test/isolation/isolation_test.go::TestPA08_A05_TTLStopsOrphanAndFence`
- `test/isolation/isolation_test.go::TestPA08_A05_KillSupervisorProcess`

## INV-11

> Atomic budget reserve before a paid call or child; unknown charges held; actual recorded.

- **Status:** not-yet-implemented
- **Owning specs:** [PA-03](../../specs/PA-03.md), [PA-14](../../specs/PA-14.md), [PA-15](../../specs/PA-15.md), [PA-18](../../specs/PA-18.md), [PA-22](../../specs/PA-22.md)
- **What is demonstrated:** Nothing. No budget table, ledger, reservation code or global model slot exists in migrations or source; the W0-02 mock model path is not budgeted.
- **Gap:** The entire invariant: reserve-before-I/O, hierarchical earmarks, unknown-charge hold, overrun record and the two global model slots.
- **Planned work:** W0-05b (integer micro-USD reserve, parent earmark, unknown held, global slot)
- **Planned acceptance IDs:** PA-18-A01, PA-18-A02, PA-18-A03, PA-18-A04, AUD-18-T1, PA-03-A04, PA-03-A05, PA-15-A03
- **Residual risk:** Cost exhaustion and double counting are completely unprotected; the mock model call in W0-02 does not reserve a budget, so no paid adapter may be added before W0-05b.

Mapped tests: none.

## INV-12

> Evidence distinguishes requested, approved, attempted, confirmed, rejected, unknown and cancelled.

- **Status:** not-yet-implemented
- **Owning specs:** [PA-02](../../specs/PA-02.md), [PA-06](../../specs/PA-06.md), [PA-07](../../specs/PA-07.md), [PA-16](../../specs/PA-16.md), [PA-17](../../specs/PA-17.md), [PA-18](../../specs/PA-18.md), [PA-20](../../specs/PA-20.md)
- **What is demonstrated:** Nothing demonstrates the invariant. Related fragments only: the run workflow keeps an unknown model step distinct from success or failure, cancellation does not rewrite it, and the supervisor records lease death evidence. There is no action state machine and no UI projection of effect states.
- **Gap:** Action ledger states (proposed through confirmed/rejected/unknown), the audit chain and independent confirmation evidence do not exist.
- **Planned work:** W0-03b/d (action ledger states, independent effect recorder), W0-05c (audit chain)
- **Planned acceptance IDs:** PA-06-A07, PA-07-A07, PA-16-A04, PA-18-A06, PA-20-A02, PA-02-A04
- **Residual risk:** Until an independent effect recorder exists, a model or UI claim of success cannot be distinguished from confirmation; unknown must remain visible to the owner.

Mapped tests: none.

Related fragments (not counted as coverage):

- `test/integration/runtime_test.go::TestPA02_A02_UnknownAttemptNotResent`
- `internal/runtime/workflow_test.go::TestPA02_A04_CancelWaitingReconciliationUnknownNotRetried`
- `internal/sandbox/supervisor_test.go::TestPA08_A04_DeathEvidenceRecorded`

## Global residual risks

These apply to every invariant and are not removed by any test in this matrix (see the [threat model](threat-model.md) and the evidence READMEs).

- **Host or root compromise** bypasses local controls (firewall, supervisor, witness files, process memory); the platform is not claimed to be host-proof.
- **gVisor is not VM-equivalent isolation.** A sentry or host-kernel escape defeats the sandbox controls; the MicroVM ADR trigger is unchanged. The egress proxy currently runs inside the root supervisor process.
- **Isolation evidence is nested dev-VM evidence** (Docker Desktop linuxkit VM, runsc `systrap`, no KVM, one architecture). The PA-23 production Linux host, host nftables on the real uplink, real DNS, global IPv6 and capacity (PA-23-A05) are blocked. G0 stays blocked for W0-04.
- **Public GET can have effects**; controlled retrieval is not universally read-only. Authenticated site scripts may mutate state; no authenticated automation exists or is claimed.
- **LLM behavior is probabilistic**; deterministic policy, negative tests and independent evidence reduce the risk but do not eliminate it. No real model provider, connector or notification is exercised.
- **Accepted external actions cannot be reversed**, provider charges may exceed estimates and remote revocation may fail; none is testable until the ledger, budget and credential slices exist.
- **The independent witness must itself be protected**; a compromised host plus an off-host anchor remains residual. Backup retention means deletion is not instant everywhere.
- **The Temporal test server has no frontend authentication or mTLS** (evidence/W0-02); production requires it. Workers and API ran in one process, so OS-level SIGKILL of separate processes was not demonstrated.
- **Mocks do not authorize anything real.** The mock model and egress stand-ins show behavior of the code under test only.
- **Guard limits.** The guard proves a mapping exists and names real test functions; it does not prove a named test is sufficient for the invariant, and a later rename or removal fails it by design.

## Closing PA-01-A05

PA-01-A05 can move to `pass` only when every invariant is either covered by passing mandatory tests for its whole statement or, where the evidence needs an unavailable environment, recorded as `environment-blocked` evidence accepted by the owner. Today 9 invariants are partially covered and 3 have no demonstrating test. The largest gaps are INV-06 and INV-12 (M04 action and approval transaction, W0-03), INV-11 (budget, W0-05b) and INV-10 (independent witness and restore, W0-05d and W0-06). Update `planning/invariants.json`, this file and the traceability row together when a work item lands.
