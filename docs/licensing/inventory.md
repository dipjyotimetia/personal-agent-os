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
| gVisor runsc | release-20261123.2 | Apache-2.0 | upstream read |
| github.com/google/uuid (test oracle only) | v1.6.0 | BSD-3-Clause | upstream read |
| PostgreSQL | 18.x | PostgreSQL License | unverified |
| Go toolchain | go1.27.4 | BSD-3-Clause | unverified |
| Node.js | 24 LTS | MIT | unverified |
