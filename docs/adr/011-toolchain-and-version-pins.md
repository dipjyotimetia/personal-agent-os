# ADR-011 — Toolchain and version pins

- Status: Proposed
- Date: 2026-11-29
- Owner approval / evidence: pending; host and primary-source evidence below (W0-01a)
- Related specifications and gates: [PA-01](../../specs/PA-01.md), [PA-23](../../specs/PA-23.md), [OD-01](../../planning/open-decisions.md), [W0-01](../../planning/phase-0/W0-01.md), G0

## Context
OD-01 requires verified Go, Temporal server/SDK, PostgreSQL/pgvector and runsc versions; nothing may be assumed. Evidence collected 2026-11-29.

Host (commands run): `go version` → go1.27.4 darwin/arm64; `node --version` → v24.18.0; `docker --version` → 29.9.3, daemon VM `linux aarch64`, kernel 7.0.14-linuxkit, runtimes `runc` only; `psql --version` → 19.0 (client only, no `postgres` server binary); `temporal --version` → CLI 1.10.1 (Server 1.32.2, UI 2.56.4); `runsc` not installed; Darwin 27.2.0 arm64.

Primary sources: go.dev release history (go1.27.4 latest, 2026-11-10; go1.26.11 prior major), nodejs.org releases (v26 and v24 LTS lines; v24.22.3 latest v24), postgresql.org versioning (19.0, 18.7, 17.12 supported), pgvector tags (v0.8.7, Postgres 13+), Docker Hub `pgvector/pgvector:0.8.7-pg18-trixie` (multi-arch), Temporal server releases (v1.32.2), gVisor install docs (x86_64/ARM64, Linux ≥ 5.6, latest tag release-20261123.2). Go module versions from `go list -m -versions`.

## Decision
Candidate pins (proposed, each must be proven by actual tests before acceptance):

| Component | Candidate | Evidence state |
|---|---|---|
| Go toolchain | go1.27.4 (`toolchain` directive); fallback go1.26.11; ≥1.26 required by goose/testcontainers/Temporal SDK | host verified |
| UUID | own `contracts.UUID [16]byte`, `crypto/rand` v4/v7 (RFC 9562), strict lower-case canonical text, zero rejected; no UUID dependency in `internal/contracts` | design only |
| pgx | `github.com/jackc/pgx/v5` v5.13.0 | module listed |
| Migrations | `github.com/pressly/goose/v3` v3.30.2, SQL migrations, separate migrator role | module listed |
| sqlc | v1.31.1 optional generate-time tool; decision deferred | module listed |
| PostgreSQL | 18.x (image `pgvector/pgvector:0.8.7-pg18-trixie`, pin by digest at use) for test and production baseline; 19.0 deferred as too new | not yet run |
| pgvector-go | v0.4.1, only with PA-12 embeddings | deferred |
| Temporal | server 1.32.2 (`temporalio/server:1.32.2@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670`, multi-arch index) + schema tooling `temporalio/admin-tools:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754` + `go.temporal.io/sdk` v1.52.0 (`go.temporal.io/api` v1.64.3); PostgreSQL 18 persistence (schema 1.19) and visibility (schema 1.14) databases with separate roles, plugin `postgres12`; no `start-dev` server in tests | pair verified on macOS arm64/Docker by W0-02 integration (start, schema, workflows, Continue-As-New, replay); Linux/CI unverified |
| gVisor | runsc release-20261123.2 (`gvisor.tar.bz2`, aarch64 sha512 pinned in `scripts/isolation/run.sh`), platform systrap | runs in the nested dev VM (W0-04 evidence); production host and x86_64 unverified |
| Node | 24 LTS line (upgrade host to latest v24 patch); only for future UI | unverified |
| Real-Postgres tests | Docker container started by test harness/`make`, DSN via env; testcontainers-go v0.45.0 deferred (dependency weight) | pending |

## Alternatives
`github.com/google/uuid` (BSD-3-Clause) or `gofrs/uuid` (MIT) as the canonical ID type: rejected for `internal/contracts` to keep the import DAG dependency-free and enforce zero rejection at the type; acceptable as test oracle. PostgreSQL 19.0: newest, deferred until exercised. testcontainers-go: convenient but heavy; revisit.

## Consequences
Pins are candidates; dependency upgrades require compatibility evidence and inventory update. macOS host cannot run gVisor natively; W0-04 must use a Linux host/VM.

## Validation
Blockers recorded, not passes:
- B1 — W0-04 real isolation: runsc requires Linux ≥ 5.6. This host is macOS. W0-04 ran runsc release-20261123.2 (systrap) inside a privileged Debian container on the Docker Desktop VM (linuxkit 7.0.14, aarch64) and recorded nested dev-VM evidence ([evidence/W0-04](../../evidence/W0-04/README.md)). That VM is not the PA-23 target profile: production-host isolation remains blocked. The release ships only a same-origin `.sha512` (no signature was verified); the digest is pinned in the runner script.
- B2 — Real Postgres: no local server; tests depend on the Docker daemon (now running).
- B3 — Temporal server/SDK pairing: verified by W0-02 ([evidence](../../evidence/W0-02/README.md)) on this host only (real server 1.32.2 started from the pinned image against PostgreSQL 18 with supported `temporal-sql-tool` schema setup, SDK 1.52.0 workers, replay of recorded histories). Still open: Linux amd64 CI run, PA-23 host profile, upgrade from an older server/schema. pgvector on PG18 still untested (PA-12).
- B7 — Temporal Go SDK pulls `github.com/nexus-rpc/nexus-proto-annotations` v0.1.0, whose module ships no LICENSE file; license unverified, needs owner review before release ([inventory](../licensing/inventory.md)).
- B4 — Chromium (OD-01) deferred to PA-09/G4.
- B5 — Licenses read from upstream default branches; tagged versions and transitive deps must be inventoried once `go.mod` exists ([inventory](../licensing/inventory.md)).
- B6 — PA-23 host profile (Linux server) not measured; development host differs.

## Change impact
OD-01 partially addressed (versions identified, compatibility unproven). Affects W0-01b/c module setup, W0-02 Temporal (pair now verified on the development host), W0-04 sandbox. No gate changed.
