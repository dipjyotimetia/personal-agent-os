# Third-party license inventory (candidate)

Direct candidates only, from [ADR-011](../adr/011-toolchain-and-version-pins.md). Licenses were read from upstream default-branch LICENSE files on 2026-11-29 unless marked unverified; tagged versions and transitive dependencies must be re-checked from `go.mod` with an SBOM/license tool. No project license is selected ([LICENSE-PENDING](../../LICENSE-PENDING.md)).

| Component | Version | License | State |
|---|---|---|---|
| github.com/jackc/pgx/v5 | v5.13.0 | MIT | upstream read |
| github.com/pressly/goose/v3 | v3.30.2 | MIT | upstream read |
| github.com/sqlc-dev/sqlc (tool) | v1.31.1 | MIT | upstream read |
| github.com/testcontainers/testcontainers-go | v0.45.0 | MIT | upstream read, deferred |
| go.temporal.io/sdk | v1.52.0 | MIT | upstream read |
| Temporal server | 1.32.2 | MIT | upstream read |
| github.com/pgvector/pgvector-go | v0.4.1 | MIT | upstream read, deferred |
| pgvector extension | 0.8.7 | PostgreSQL License | upstream read |
| gVisor runsc | release-20261123.2 | Apache-2.0 | upstream read; binary downloaded and sha512-verified by `scripts/isolation/run.sh` for dev isolation tests only, not vendored or redistributed |
| github.com/google/uuid (test oracle only) | v1.6.0 | BSD-3-Clause | upstream read |
| PostgreSQL | 18.x | PostgreSQL License | unverified |
| Go toolchain | go1.27.4 | BSD-3-Clause | unverified |
| Node.js | 24 LTS | MIT | unverified |

## W0-04 dev-only test images (not shipped)

The `make test-isolation` runner image (`test/isolation/Dockerfile`) is built locally from `debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` (trixie-slim, arm64) plus Debian packages nftables 1.1.3-1 (GPL-2.0), iproute2 6.15.0-1 (GPL-2.0) and procps 2:4.0.4-9 (GPL-2.0+/LGPL); it is never pushed or distributed. No new Go module was added by W0-04 (stdlib plus existing pgx/goose only; `pgxpool` is part of pgx v5.13.0).

## W0-03 (broker, ledger, approvals, reconciliation)

No new Go module and no new container image: `go.mod`/`go.sum` are unchanged. The new packages (`internal/canonical`, `internal/outbox`, `internal/audit`, `internal/capabilities`, `internal/actionledger`, `internal/approvals`, `internal/reconciliation`, `internal/broker` and the test fakes `internal/approvals/approvalstest`, `internal/broker/effecttest`) use only the standard library (including `net/http/httptest` for the loopback mock effect service) and reach PostgreSQL only through `internal/store`. The RFC 8785 subset encoder and the synthetic WebAuthn-shaped verifier are local code, not vetted libraries: real passkeys (G1) need a vetted WebAuthn library and its license review. The integration test `TestW0_03_MigrationOrderMissingRefused` imports goose v3.30.2 and pgx `stdlib` directly (test code only, existing modules).

## Resolved Go modules in the build graph (W0-01c)

From `go.mod`/`go list -deps ./...` after `go mod tidy` (2026-11-29). License read from the LICENSE file of the exact tagged version in the local module cache (header text matched by hand, no SBOM tool yet). The approved set is enforced by `internal/archtest` (`approvedModules`); only `internal/store` may import third-party packages directly.

| Module | Version | License | Use |
|---|---|---|---|
| github.com/jackc/pgx/v5 | v5.13.0 | MIT | direct (internal/store) |
| github.com/pressly/goose/v3 | v3.30.2 | MIT | direct (internal/store) |
| github.com/jackc/pgpassfile | v1.0.0 | MIT | transitive (pgx) |
| github.com/jackc/pgservicefile | v0.0.0-20240606120523-5a60cdf6a761 | MIT | transitive (pgx) |
| github.com/jackc/puddle/v2 | v2.2.3 | MIT | transitive (pgx/pgxpool via stdlib) |
| github.com/mfridman/interpolate | v0.2.0 | MIT | transitive (goose) |
| go.uber.org/multierr | v1.11.0 | MIT | transitive (goose) |
| golang.org/x/sync | v0.25.0 | BSD-3-Clause | transitive |
| golang.org/x/text | v0.44.0 | BSD-3-Clause | transitive (pgx) |

`go.mod` now declares `go 1.26.0` (raised from `1.26` by `go get`, required by goose v3.30.2); toolchain stays go1.27.4. Test-only modules of dependencies (e.g. goose's sqlite drivers) appear in `go.sum` but are not compiled into this module.

## Modules added by W0-02 (Temporal SDK)

Resolved by `go get go.temporal.io/sdk@v1.52.0` + `go mod tidy` (2026-11-29); license read from the LICENSE file of the exact version in the local module cache (header matched by hand, no SBOM tool yet). Enforced by `internal/archtest` `approvedModules`; only `internal/store`, `internal/runtime` and the test-fake package `internal/runtime/runtimetest` import third-party packages directly.

| Module | Version | License | Use |
|---|---|---|---|
| go.temporal.io/sdk | v1.52.0 | MIT | direct (internal/runtime) |
| go.temporal.io/api | v1.64.3 | MIT | direct (internal/runtime, runtimetest) |
| google.golang.org/protobuf | v1.36.12 | BSD-3-Clause | direct (runtimetest history walker); transitive |
| google.golang.org/grpc | v1.85.0 | Apache-2.0 | transitive (SDK) |
| google.golang.org/genproto/googleapis/api | v0.0.0-20261110000943-09e21b237f2c | Apache-2.0 | transitive |
| google.golang.org/genproto/googleapis/rpc | v0.0.0-20261110000943-09e21b237f2c | Apache-2.0 | transitive |
| github.com/grpc-ecosystem/go-grpc-middleware/v2 | v2.3.2 | Apache-2.0 | transitive |
| github.com/grpc-ecosystem/grpc-gateway/v2 | v2.22.0 | BSD-3-Clause | transitive |
| github.com/gogo/protobuf | v1.3.2 | BSD-3-Clause | transitive |
| github.com/nexus-rpc/sdk-go | v0.8.0 | MIT | transitive |
| github.com/nexus-rpc/nexus-proto-annotations | v0.1.0 | **unverified: module ships no LICENSE file** | transitive (go.temporal.io/api/workflowservice); owner review required before release (ADR-011 B7) |
| github.com/facebookgo/clock | v0.0.0-20150410010913-600d898af40a | MIT | transitive |
| github.com/robfig/cron | v1.2.0 | MIT | transitive |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | transitive (SDK); not used by this module's code |
| github.com/stretchr/testify | v1.12.1 | MIT | linked via SDK internal test-suite support; direct only in `_test.go` |
| github.com/stretchr/objx | v0.5.3 | MIT | transitive (testify) |
| github.com/golang/mock | v1.6.0 | Apache-2.0 | transitive (SDK) |
| go.yaml.in/yaml/v3 | v3.0.6 | MIT and Apache-2.0 (dual-file) | transitive |
| golang.org/x/net | v0.62.0 | BSD-3-Clause | transitive (grpc) |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause | transitive |
| golang.org/x/time | v0.3.0 | BSD-3-Clause | transitive |

Container images used only by the integration harness (not distributed): `temporalio/server:1.32.2` and `temporalio/admin-tools:1.32.2` (image label `org.opencontainers.image.licenses=MIT`; digests in ADR-011), `pgvector/pgvector:0.8.7-pg18-trixie` (as W0-01).
