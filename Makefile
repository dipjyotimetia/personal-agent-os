# W0-01c/W0-02 developer targets. DSNs come from the environment only; never commit them.
GO ?= go
INTEGRATION_PKGS ?= ./test/integration/...
TEMPORAL_TESTS ?= 'TestW0_02|TestPA02_A0|TestPA02_Dispatch'

.PHONY: test test-integration test-isolation test-temporal record-temporal-fixtures vet fmt-check migrate

## Unit + race tests (no database required). Includes replay of the
## committed Temporal history fixtures (test/fixtures/temporal).
test:
	$(GO) test -race -count=1 ./...

## Real PostgreSQL + real Temporal tests. The harness starts throwaway,
## digest-pinned containers with docker: the app PostgreSQL (or
## PA_TEST_DATABASE_URL, superuser DSN of a disposable cluster) and, on first
## use by a W0-02 test, a separate Temporal PostgreSQL, the Temporal schema
## setup (temporal-sql-tool from temporalio/admin-tools) and
## temporalio/server 1.32.2. Everything is removed afterwards.
test-integration:
	$(GO) test -race -count=1 -tags=integration $(INTEGRATION_PKGS)

## W0-04 real Linux isolation (gVisor runsc, netns/nftables, cgroups, real
## PostgreSQL) inside a privileged local dev container. Nested dev-VM
## evidence only; NOT PA-23 production-host evidence. Requires Docker.
test-isolation:
	./scripts/isolation/run.sh

## Only the W0-02 Temporal/outbox integration tests.
test-temporal:
	$(GO) test -race -count=1 -tags=integration -run $(TEMPORAL_TESTS) $(INTEGRATION_PKGS)

## Re-record the synthetic replay fixtures from a real server. Review the
## diff (synthetic IDs only) before committing; a changed history means a
## workflow code change that needs versioning.
record-temporal-fixtures:
	PA_RECORD_TEMPORAL_FIXTURES=1 $(GO) test -count=1 -tags=integration -run 'TestPA02_A05|TestPA02_A06_History' $(INTEGRATION_PKGS)

vet:
	$(GO) vet ./...
	$(GO) vet -tags=integration ./...
	GOOS=linux $(GO) vet -tags=linux_isolation ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }

## DEV ONLY: bootstrap roles/schema with PA_ADMIN_DATABASE_URL (superuser),
## then apply migrations as a LOGIN member of pa_migrator
## (PA_MIGRATOR_DATABASE_URL).
migrate:
	$(GO) run ./cmd/pa-migrate -bootstrap
