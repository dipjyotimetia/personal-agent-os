# W0-01c developer targets. DSNs come from the environment only; never commit them.
GO ?= go
INTEGRATION_PKGS ?= ./test/integration/...

.PHONY: test test-integration test-isolation vet fmt-check migrate

## Unit + race tests (no database required).
test:
	$(GO) test -race -count=1 ./...

## Real PostgreSQL tests: starts a throwaway pinned container via docker,
## or uses PA_TEST_DATABASE_URL (superuser DSN of a disposable cluster).
test-integration:
	$(GO) test -race -count=1 -tags=integration $(INTEGRATION_PKGS)

## W0-04 real Linux isolation (gVisor runsc, netns/nftables, cgroups, real
## PostgreSQL) inside a privileged local dev container. Nested dev-VM
## evidence only; NOT PA-23 production-host evidence. Requires Docker.
test-isolation:
	./scripts/isolation/run.sh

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
