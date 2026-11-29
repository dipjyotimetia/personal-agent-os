# W0-02 evidence index

Evidence for W0-02a-d (real Temporal server, root run + outbox dispatcher, durable steps and projection, cancellation, replay and Continue-As-New). Synthetic data and the synthetic mock model only; no real provider, connector, credential or notification. **This is slice evidence, not gate evidence: G0 remains blocked_pending_evidence and no gate is enabled.**

## Identity of the run

| Item | Value |
|---|---|
| Base commit | `ba0021c2febdd995fd09841fc6c236176c7223b2` (W0-01d), branch `w0-02-temporal` |
| Tree state | Base plus the uncommitted W0-02 changes listed in "Files" below; results apply to that tree. The W0-02 commit SHA is not yet known. |
| Date (UTC) | 2026-11-29 (final runs completed about 10:40Z) |
| Host | Darwin 27.2.0 arm64 (macOS), Go `go1.27.4 darwin/arm64`, module `go 1.26.0` / `toolchain go1.27.4` |
| Docker server | 29.9.3, linux/arm64 VM |
| App PostgreSQL image | `pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa` (also used for the separate Temporal cluster) |
| Temporal server image | `temporalio/server:1.32.2@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670` (OCI index, amd64+arm64; label revision `6d085822273f4336796e6959c73ab1d14a23eb77`) — reported server version `1.32.2` via `GetSystemInfo` |
| Temporal schema tool image | `temporalio/admin-tools:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754` (OCI index, amd64+arm64) |
| Temporal schemas | persistence `temporal` curr_version **1.19**, visibility `temporal_visibility` curr_version **1.14** (`temporal-sql-tool --plugin postgres12 setup-schema -v 0.0` + `update-schema -d /etc/temporal/schema/postgresql/v12/{temporal,visibility}/versioned`) |
| Go dependencies | `go.temporal.io/sdk` v1.52.0 (`temporal.SDKVersion` asserted), `go.temporal.io/api` v1.64.3, pgx v5.13.0, goose v3.30.2; full list in [license inventory](../../docs/licensing/inventory.md) |
| App schema | 00001-00003 unchanged; **no migration added** (00004 unused) |

## W0-02a: production-shaped Temporal, not an embedded server

`test/integration/temporal_harness_test.go` starts, on first use: a dedicated PostgreSQL 18 container on a private Docker network; databases `temporal` and `temporal_visibility` owned by LOGIN roles `temporal_persistence` / `temporal_visibility` (random in-memory passwords, NOSUPERUSER/NOCREATEDB/NOCREATEROLE, `REVOKE ALL ... FROM PUBLIC`); schema setup with the supported tool run as each database's own role; `temporalio/server` with `DB=postgres12`, separate `POSTGRES_USER/PWD` and `VISIBILITY_POSTGRES_USER/PWD`, dynamic config [`test/temporal/dynamicconfig.yaml`](../../test/temporal/dynamicconfig.yaml), frontend published on a random 127.0.0.1 port; namespace `pa-it` (24h retention) registered through the SDK namespace client. `TestW0_02a_TemporalProductionShape` asserts the server and SDK versions, non-empty schema versions, that neither Temporal role can connect to the other database, that both are unprivileged, and that the application cluster contains no `temporal*` role. Stack start (schema setup to usable namespace) took about 4 s with images present. `temporal server start-dev` was not used anywhere.

Resource usage at teardown of the final run (docker stats, after the full suite): server `cpu=2.71% mem=160MiB pids=16`, Temporal PostgreSQL `cpu=0.31% mem=142.6MiB pids=52 block-write=98.7MB`; database sizes `temporal=10 MB`, `temporal_visibility=11 MB`. Whole integration package: about 30 s wall time.

## Commands and results (final tree)

| Command | Exit | Pass | Fail | Skip | Detail |
|---|---|---|---|---|---|
| `gofmt -l .` (`make fmt-check`) | 0 | — | — | — | empty |
| `go vet ./...` and `go vet -tags=integration ./...` (`make vet`) | 0 | — | — | — | |
| `go test -race -count=1 -json ./...` (= `make test`) | 0 | 98 | 0 | 0 | [unit-summary.md](unit-summary.md) |
| `go test -race -count=1 -tags=integration -json ./test/integration/...` (= `make test-integration`, also run via make: exit 0) | 0 | 35 | 0 | 0 | [integration-summary.md](integration-summary.md) |
| `python3 scripts/validate_docs.py` | 0 | — | — | — | PASS: 23 specs, 180 acceptance IDs, 24 subtasks |

Counts are test-level events including subtests (W0-01 baseline was 83 unit / 18 integration; W0-02 adds 15 unit and 17 integration tests). Package-level `skip` lines are packages without test files, not skipped tests. No mandatory test was skipped. After every run `docker ps -a --filter name=pa-it` and `docker network ls --filter name=pa-it` were empty (all harness containers and networks removed). Replay fixtures were recorded once with `make record-temporal-fixtures` (`PA_RECORD_TEMPORAL_FIXTURES=1`) from the real server and reviewed: synthetic UUIDs, task-queue names, identities `pa-it-worker`/`pa-it-client`, sticky queue names rewritten to `pa-it-sticky` (the SDK embeds the host name there).

Not run here: the GitHub Actions workflow (now also pulls the two Temporal images) has not executed on a Linux runner.

## Design decisions recorded by this slice

- **Fence for tests:** the system installs halted. Tests open or move the fence only with a `pa_supervisor` login doing the same CAS `UPDATE system_state ... revision = revision + 1` a supervisor halt/resume uses (`setFence` in `test/integration/runtime_harness_test.go`). Production code always reads the fence: `CreateRootRunTx` refuses when halted (HALTED), the dispatcher defers starts while halted and quarantines starts whose captured fence (restore epoch or halt generation) is stale, `CompleteModelStep` refuses to claim a model attempt when halted (run -> `paused`) or stale (run fails `stale_fence`). Cancellation is processed while halted (it only stops work).
- **Workflow ID** `agent/<runUUID>`, start with `REJECT_DUPLICATE` reuse policy, `FAIL` conflict policy and `WorkflowExecutionErrorWhenAlreadyStarted`; AlreadyStarted is reconciled by `DescribeWorkflowExecution`. Terminal runs are skipped on re-delivery (uniqueness beyond Temporal retention rests on `runs.temporal_workflow_id UNIQUE` plus this check).
- **One model call per step:** `pending -> running` claim by CAS in a committed transaction, call outside any transaction, response artifact + `response_ref` committed by CAS on `attempt_generation`. A committed response is reused; a claimed attempt without response is `UNKNOWN_EFFECT` (non-retryable) and the run waits for reconciliation (bounded by the run deadline); it is never resent.
- **Activity results are pointers.** Found during this slice: the Temporal Go SDK encodes a non-nil result even when the activity returns an error; a zero struct with `contracts.UUID`/enum fails to encode and the encoding error *replaces* the typed error, turning non-retryable HALTED/UNKNOWN_EFFECT into a retryable failure (observed: a HALTED model step was silently retried). Exported activities return `*T` (nil on error); regression test `TestPA02_ErrorResultKeepsTypedError`.
- **DB errors:** constraint/data/privilege SQLSTATE classes 23/22/42 are non-retryable; other DB errors are retryable (outage pauses progress) and DB-only activities retry without an attempt cap because they are CAS/unique-guarded.
- **Wakeups confer no authority:** the approval wakeup signal carries `(event_id, action_id)` only; `ConsumeWakeup` records `inbox(agent.wakeup, event_id)` and re-reads the decision from the action port; a duplicate is reported but harmless.
- **Continue-As-New** at the SDK suggestion or `ContinueAsNewEvents` (default 10000; fixtures recorded at 40), only at a step boundary with no open barrier, after draining buffered signals; checkpoint carries run ID, revision, last committed step and a generation counter. The threshold is part of the command sequence (negative control `TestPA02_A05_ReplayNegativeControlThreshold`).
- **History content:** activities exchange IDs, refs (artifact ID, digest, labels) and status codes; context and response bytes stay inside activities. G0 limitation: artifact rows record digest/size/labels but bytes are not stored (PA-17 blob store is later), so blobs are inserted in state `quarantine` and never claim verification.
- **Ports with synthetic fakes** (`internal/runtime/runtimetest`, a test-fake package production code cannot import — enforced by `internal/archtest`): `ModelGateway` (MockModel with an independent call recorder), `ContextSource`, `ActionPort` (stand-in for the PA-05/06/07 ledger and approvals, W0-03). Missing ports fail closed (UNAVAILABLE).
- Package layout follows the assignment (`internal/runtime`, plus `internal/systemstate` as the PA-20 fence reader) rather than the PA-02 sketch names (`internal/agent`, `internal/workflow`, `internal/activity`, `internal/store/runs`); flag for the PA-02 owner. No `cmd/pa-worker` binary yet (workers are constructed by `runtime.NewWorkers`).

## Requirement-to-test mapping

All criteria stay `pending` with `coverage: partial` in [traceability.json](../../planning/traceability.json); none is claimed pass. Gaps are stated per criterion there.

| Criterion | Executed tests | Remaining gap |
|---|---|---|
| W0-02a | `TestW0_02a_TemporalProductionShape` | Linux/CI run; PA-23 host profile; upgrade from older server/schema |
| PA-02-A01 (W0-02b) | `TestPA02_A01_RootRunOutboxAtomic`, `TestPA02_A01_CrashAfterCommitBeforeStartOneWorkflow` (API commits and disconnects, 4 racing dispatchers: 1 claim, 1 start, duplicate start rejected, re-delivery skipped), `TestPA02_A01_AmbiguousStartReconciled`, `TestPA02_DispatchFenceAndChildRules` | OS-level process kill (simulated by connection close / injected crashed-lease state); retention expiry |
| PA-02-A02 (W0-02c) | `TestPA02_A02_CrashAfterResponseCommitBeforeAck` (worker stopped after commit before ack; new worker reuses the same `response_ref`, 1 model call per step), `TestPA02_A02_UnknownAttemptNotResent`, `TestPA02_A03_ConcurrentStepCompletionCAS`, unit `TestPA02_ErrorResultKeepsTypedError` | proposal ordinals/tool calls need the PA-05/06 ledger (W0-03); PA-18 reservations |
| PA-02-A03 (W0-02c) | `TestPA02_A03_DuplicateSignalNoDoubleStep` (real server: early, duplicate, foreign and 4 concurrent identical signals; one commit per step; one inbox row per event), `TestPA02_A03_ConcurrentStepCompletionCAS` (8 racing attempts: 1 model call, 1 commit), unit `TestPA02_A03_*` | real PA-07 approvals/expiry; outbox-delivered wakeups (W0-03) |
| PA-02-A04 (W0-02d) | `TestPA02_A04_CancelQueuedBeforeDispatch`, `TestPA02_A04_CancelWaitingApprovalAndRunning`, `TestPA02_A04_HaltPausesThenCancelOrResume`, `TestPA02_A02_UnknownAttemptNotResent` (waiting_reconciliation), unit `TestPA02_A04_*` | waiting_child (PA-15), lease/child cancellation, ledger unknown preservation |
| PA-02-A05 (W0-02d) | `TestPA02_A05_ContinueAsNewPreservesIDsAndApprovals` (3 executions, 6 steps each committed once, approval after Continue-As-New), `TestPA02_A05_ReplayNegativeControl`, unit `TestPA02_A05_ReplayRecordedHistories` (5 committed fixtures), `TestPA02_A05_ReplayNegativeControlThreshold`, `TestPA02_A05_WorkflowSourceDeterminism`, `TestPA02_A05_ContinueAsNew*` | histories from an older released version (none exists); worker versioning |
| PA-02-A06 (W0-02d) | `TestPA02_A06_HistoryHasNoContent` (every decoded string/bytes field of 2 executions, 118 events), `TestPA02_A06_TemporalOutageNoBypass`, `TestPA02_A06_DBOutageFailsClosed`, fixture canary scan in `TestPA02_A05_ReplayRecordedHistories` | Authorizer at dispatch sinks (W0-03/W0-05) |
| AUD-02-T1 | child rows never dispatched, crash around model claim/response, active-approval replay, cancellation (tests above) | PA-15 child start API; direct-mode malicious tool proposal |
| PA-03-A05, PA-19-A03, PA-23-A02 | partial supporting evidence, see traceability notes | as stated there |

## Negative controls

- `TestPA02_A06_HistoryHasNoContent`: a workflow started with the canary in its input must be detected by the history scanner (it is).
- `TestPA02_A05_ReplayNegativeControl` (real history vs changed workflow code) and `TestPA02_A05_ReplayNegativeControlThreshold` (fixture vs changed Continue-As-New threshold) must fail replay (they do).
- `TestPA02_A05_WorkflowSourceDeterminism`: planted `time.Now`, `rand.Intn`, `go`, native `select` and I/O imports must be flagged.
- `TestPA02_ErrorResultKeepsTypedError`: guards the SDK error-replacement behaviour described above.
- `TestPA02_A06_TemporalOutageNoBypass` / `TestPA02_A06_DBOutageFailsClosed`: unreachable Temporal or DB must not start, call the model or change run state.
- W0-01 controls (import DAG, fixture scanner) still pass with the new fixtures and module allowlist.

## Blocked, failed, skipped

- Failed: none. Skipped: none.
- Blocked / not demonstrated: execution on Linux amd64 (CI not yet run) and on the PA-23 target host; OS-level SIGKILL of separate worker/API processes (workers are in-process; crashes are simulated by stopping workers mid-activity and closing connections); Temporal frontend authentication (the test server runs without authorizer/mTLS; production requires mTLS per contracts.md); upgrade/replay from an older server or schema version.

## Residual risks

- `github.com/nexus-rpc/nexus-proto-annotations` v0.1.0 (pulled by the Temporal API module) ships no LICENSE file: license unverified (ADR-011 B7).
- The Temporal SDK links testify/objx/golang-mock into production binaries via its internal test-suite support.
- Replay fixtures are recorded from this code version only; they protect future changes, not past ones. Changing `ContinueAsNewEvents` changes command sequences of new histories.
- A claimed-but-unknown model attempt parks the run until cancel or deadline; the reconciliation / explicitly authorized new attempt path (PA-03/PA-18) does not exist yet.
- Content bytes are not persisted (no blob store); the context digest is re-verified by re-assembling from the (deterministic) `ContextSource` before the model call.
- Dispatcher retries Temporal-unavailable starts with exponential backoff capped at 5 minutes without an attempts ceiling or alert (alerting is PA-21/PA-23).

## Rollback or forward recovery

No schema change: rollback is reverting the W0-02 commit (go.mod/go.sum, new packages, tests, fixtures, docs). Workflows started by this code exist only in disposable test servers. Once real histories exist, rollback is allowed only to code that replays them; otherwise forward-fix with Temporal versioning. Gate state unchanged.

## Next eligible task

W0-03 (mock broker, ledger, approvals and reconciliation) now has W0-02 evidence to build on once the owner accepts this slice; W0-04 remains independently eligible. Not started here.
