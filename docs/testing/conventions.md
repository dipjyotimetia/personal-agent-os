# Test conventions

Applies to all Go tests in this repository (W0-01d baseline). Source code and tests are authoritative; this file records how to name, run and evidence them. See also [AGENTS.md](../../AGENTS.md), [traceability manifest](../../planning/traceability.json) and [synthetic fixtures](../../test/fixtures/README.md).

## Naming

- Acceptance tests: `TestPAxx_Ayy_<Behavior>` (spec PA-xx, criterion A-yy, for example `TestPA01_A04_RuntimeDDLDenied`).
- Audit tests: `TestAUDxx_Tn_<Behavior>` (for example `TestAUD01_T1_ImportDAG`).
- Supporting tests that cover part of a criterion but are not the criterion itself: `TestPAxx_<Behavior>`; slice-level checks: `TestW0_01x_<Behavior>`.
- Negative controls end in `NegativeControl` and must prove the guard fires on a planted violation.
- One mapping rule: a test name carrying a criterion ID must be listed under that criterion in [traceability.json](../../planning/traceability.json), and a criterion is only `pass` when every clause of the spec text is covered by tests that ran and passed.

## Layout and build tags

| Kind | Location | Needs |
|---|---|---|
| Unit / property / architecture | `internal/<pkg>/*_test.go` | Go only; no network, no database |
| Real PostgreSQL integration | `test/integration/*_test.go` with `//go:build integration` | Docker or `PA_TEST_DATABASE_URL` |
| Synthetic fixtures | `test/fixtures/` | text only |
| Evidence | `evidence/<task>/` | summaries, no raw secrets |

Integration tests must never run in a plain `go test ./...`: they are behind the `integration` build tag.

## Make targets

```sh
make test              # go test -race -count=1 ./...
make test-integration  # go test -race -count=1 -tags=integration ./test/integration/... (PostgreSQL + Temporal)
make test-temporal     # only the W0-02 Temporal/outbox integration tests
make record-temporal-fixtures  # re-record synthetic replay histories (review before commit)
make vet               # go vet (with and without the integration tag)
make fmt-check         # fails if gofmt -l is non-empty
make migrate           # DEV ONLY: bootstrap roles, then apply migrations
python3 scripts/validate_docs.py   # documentation and manifest validation
```

## Real PostgreSQL via Docker

The harness (`test/integration/harness_test.go`) starts a throwaway container from a pinned image (`pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa`, override with `PA_TEST_PG_IMAGE`) on a random loopback port with a random in-memory password and removes it afterwards. To use an existing disposable cluster instead, set `PA_TEST_DATABASE_URL` to a superuser DSN; never point it at a database with real data. Each test creates a fresh database bootstrapped with `migrations/bootstrap/roles.sql`. DSNs and passwords come from the environment only and are never committed.

## Real Temporal via Docker (W0-02)

The first W0-02 test calls `needTemporal` (`test/integration/temporal_harness_test.go`), which starts a production-shaped stack, never an embedded dev server: a separate PostgreSQL container, databases `temporal` and `temporal_visibility` owned by two distinct non-superuser roles with random in-memory passwords, schema setup with `temporal-sql-tool` from the digest-pinned `temporalio/admin-tools:1.32.2`, then the digest-pinned `temporalio/server:1.32.2` with separate persistence/visibility credentials, frontend on a random loopback port, and namespace `pa-it` registered via the SDK. Each test uses its own task queues and a fresh app database whose fence is opened through the `pa_supervisor` role. Docker stats and database sizes are printed at teardown; all containers and the network are removed. A Docker failure fails the test (no skip). Override images with `PA_TEST_TEMPORAL_IMAGE` / `PA_TEST_TEMPORAL_ADMIN_IMAGE`.

Replay fixtures live in `test/fixtures/temporal/` (synthetic IDs only; sticky task-queue names, which embed the host name, are rewritten when recording). `internal/runtime/replay_test.go` replays them in the plain unit suite with the recording Continue-As-New threshold; a replay failure after a workflow change means the change needs Temporal versioning, not a fixture refresh.

## Rules

- Never mark a skipped, blocked or failed test as pass. A mandatory test that skips is a failure of the slice. Do not use `t.Skip` for missing prerequisites of mandatory tests; fail instead (the harness fails when Docker or the database is unavailable).
- No real provider calls, connectors, notification sends or credentials in tests or CI. Synthetic data only.
- Always run with `-race -count=1`; do not rely on cached results.
- Concurrency claims (unique claims, CAS activation) need a test that actually races goroutines against the real database.
- Negative tests assert the specific failure (SQLSTATE, sentinel error), not just "an error".
- Security-sensitive error values must not echo payloads; tests assert that where applicable.

## Evidence layout

`evidence/<task>/README.md` is the index. It records commit SHA and tree state, Go and Docker versions, image digest, date, exact command, pass/fail/skip counts, and links the per-run summaries (`unit-summary.md`, `integration-summary.md`) that list every test with its result. Raw `go test -json` output is not committed; regenerate summaries with:

```sh
go test -race -count=1 -json ./... > /tmp/unit.json
python3 scripts/summarize_gotest.py /tmp/unit.json > evidence/<task>/unit-summary.md
```

The evidence tree is scanned by `TestAUD01_T1_SyntheticFixturesOnly`. Evidence is bound to the commit and tree state it names; any relevant change invalidates it. Traceability `evidence_ref` points at the evidence index, and gates stay `blocked_pending_evidence` until the owner approves (see [release gates](../../planning/release-gates.md)).
