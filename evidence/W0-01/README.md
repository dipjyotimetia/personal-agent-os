# W0-01 evidence index

Evidence for W0-01a-d (shared contracts, M01-M03 migrations, evidence and CI baseline). Synthetic data only; no real credentials, providers or connectors. **This is slice evidence, not gate evidence: G0 remains blocked_pending_evidence and no gate is enabled.**

## Identity of the run

| Item | Value |
|---|---|
| Git commit (HEAD) | `0f65a9ea21c2c74fd3b28c6594da3d4727c7b79e` (branch `w0-01-bootstrap`) |
| Tree state | Results are for HEAD plus the uncommitted W0-01d changes: documentation, `planning/*.json`, `config/schema.draft.json`, `.github/workflows/go-ci.yml`, `scripts/summarize_gotest.py`, `internal/archtest/fixtures_test.go` and `internal/archtest/config_schema_test.go`. No W0-01a-c source or migration file differs from HEAD, so the integration results apply to the HEAD migrations. The commit SHA of the W0-01d commit is not yet known. |
| Date (UTC) | 2026-11-29 (runs completed 09:48Z) |
| Host | Darwin arm64 (macOS), Go `go1.27.4 darwin/arm64`, module `go 1.26.0` / `toolchain go1.27.4` |
| Docker server | 29.9.3 (linux/arm64 VM) |
| PostgreSQL image | `pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa` (PostgreSQL 18.7) |
| Dependencies | pgx v5.13.0, goose v3.30.2 (go.mod / go.sum) |

## Commands and results

| Command | Exit | Pass | Fail | Skip | Detail |
|---|---|---|---|---|---|
| `go test -race -count=1 -json ./...` | 0 | 83 | 0 | 0 | [unit-summary.md](unit-summary.md) |
| `go test -race -count=1 -tags=integration -json ./test/integration/...` (equivalent of `make test-integration`) | 0 | 18 | 0 | 0 | [integration-summary.md](integration-summary.md) |

Counts are test-level events including subtests. The package-level `skip` entries in the unit summary are packages without test files (`cmd/pa-migrate`, `migrations`), not skipped tests. No mandatory test was skipped. Also run and passing: `gofmt -l .` (empty), `go vet ./...` and `go vet -tags=integration ./...`, `python3 scripts/validate_docs.py`.

Not run here: the new GitHub Actions workflow `.github/workflows/go-ci.yml` has not executed on a GitHub runner; its first real run is unverified.

## Requirement-to-test mapping

All criteria below remain `pending` in [traceability.json](../../planning/traceability.json) with `coverage: partial`; none is claimed pass. Gaps are stated per criterion there.

| Criterion | Executed tests (summary) | Remaining gap |
|---|---|---|
| PA-01-A01 | `TestPA01_A01_*` in `internal/policy`, `internal/contracts`, `test/integration` (deny table, unknown label/target, stale and halted fence, deny dominance, DB enum/identifier parity) | unknown capability (PA-05), real dispatch sinks |
| PA-01-A02 | `TestPA01_A02_ForgedPrincipalDenied`, `TestPA01_A02_ForgedAdminPrincipalNotDecodable` | model-authored policy edit through a real service path |
| PA-01-A03 | `TestPA01_A03_*`, `TestPA01_PermanentGatesCannotBeEnabled`, `TestPA01_A03_OneActivePolicyRevision` | real dispatcher, gate evidence binding (PA-19) |
| PA-01-A04 | `TestPA01_A04_*` (DDL denied, secret reads, backup read-only, immutability, grant inventory, cross-owner FK) | secret-version tables (PA-11, M08) |
| PA-01-A05 | none yet | INV-01-12 mapping; stays pending |
| AUD-01-T1 | import DAG and negative control, UUID/strict decode/AuthContext/Scope tests, fixture scanner and negative control, DB negative constraints | stale gate evidence, non-owner policy change via service |
| PA-04-A01 | `TestPA04_A01_Join*` (exhaustive, associative, quick) | persistence and sink enforcement (W0-05) |

Supporting tests not mapped to a criterion in this slice: `TestPA20_InitialFenceHalted`, `TestPA02_OutboxSkipLockedClaims`, `TestW0_01c_*` (clean/idempotent/upgrade/dev-down), `TestW0_01d_ConfigSchemaDraftGuards`, `TestRefValidate`, `TestCapabilityLease` and the other contract unit tests listed in the summaries.

## Negative controls

- `TestAUD01_T1_ImportDAGNegativeControl`: planted forbidden import must be flagged.
- `TestAUD01_T1_FixtureScanNegativeControl`: planted secret-like canaries (built at run time) in a temp directory must be detected by every scanner rule.

## Residual risks and unresolved items

- Single host/OS/architecture (macOS arm64 with Docker VM); Linux amd64 is covered only once the CI workflow runs.
- Real Temporal, gVisor isolation, broker, ledger and restore evidence belong to W0-02 to W0-06; G0 stays blocked.
- Raw `go test -json` output is not committed; summaries are derived with `scripts/summarize_gotest.py`. Re-run the commands above to reproduce.
- ADR-011 and ADR-012 are Proposed, pending owner approval.

Rollback or forward recovery: this slice only adds files; revert the W0-01d commit. Schema recovery is forward-fix or fenced restore (see [migration inventory](../../docs/architecture/migration-inventory.md)).
