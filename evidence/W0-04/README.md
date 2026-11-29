# W0-04 evidence index

Evidence for W0-04a-d (gVisor supervisor, network isolation, durable leases and hard TTL, workspace safety). Synthetic data only; no real credentials, providers, connectors or external network. **This is slice evidence from a nested development VM, not gate evidence and not PA-23 target-host evidence: G0 remains `blocked_pending_evidence` and no gate is enabled.**

## Identity of the run

| Item | Value |
|---|---|
| Base commit | `ba0021c2febdd995fd09841fc6c236176c7223b2` (W0-01d), branch `w0-04-sandbox` |
| Tree state | Results are for the base commit plus the uncommitted W0-04 changes listed in "Files" below. The W0-04 commit SHA is not yet known. |
| Date (UTC) | 2026-11-29 |
| Developer host | macOS (Darwin 27.2.0) arm64, Go `go1.27.4 darwin/arm64` |
| Docker | 29.9.3, daemon VM `linux/arm64`, kernel `7.0.14-linuxkit`, cgroup v2, runtimes: runc only |
| gVisor | `runsc version release-20261123.2`, from `storage.googleapis.com/gvisor/releases/release/20261123.2/aarch64/gvisor.tar.bz2` |
| gVisor checksum | sha512 `d2dc0e7456f80d47e52fdc6f84b820fb50f3c44c137e9e48b37ed692680b6dddc3335e8cbf65b5bc5851aa75e9da410b7b1cd21a5be402714456a23d070bd757`; equal to the release's published `gvisor.tar.bz2.sha512` and to the pin in `scripts/isolation/run.sh`. Only this same-origin checksum was available; **no signature was verified**. Bucket object md5 (GCS metadata) also matched. |
| runsc platform | `--platform=systrap` (KVM unavailable in the VM), `--network=none` (offline) / `--network=sandbox` in a per-lease netns (research) |
| Runner image | `pa-w04-isolation:dev` = `sha256:94acd4d8dd9b90271452618705b89b289293251619945624e01532efaa77342e`, built from `test/isolation/Dockerfile` on `debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` (trixie-slim arm64) + nftables 1.1.3-1, iproute2 6.15.0-1, procps 2:4.0.4-9; run `--privileged` on an `--internal` Docker network |
| PostgreSQL | `pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa` (unit/integration harness and isolation runner) |
| Test template | `base` rootfs built at test time from the runner's Debian userspace + `sbxprobe`, setuid bits stripped, no resolv.conf; 110,683,994 bytes; TreeDigest `e6e6ce0233e97784fe3108fd53a655cce632c1ea5f235c9d6d74de533bf902ca`, identical in all three final runs (synthetic test template, not a production template) |
| Migration | schema 00001-00003 + 00008 (`00008_m05_sandbox.sql`, owner PA-08) |

## Commands and results

| Command | Exit | Pass | Fail | Skip | Detail |
|---|---|---|---|---|---|
| `gofmt -l .` | 0 | — | — | — | empty output |
| `go vet ./...`, `go vet -tags=integration ./...`, `GOOS=linux go vet -tags=linux_isolation ./...` | 0 | — | — | — | no findings |
| `go test -race -count=1 -json ./...` | 0 | 127 | 0 | 0 | [unit-summary.md](unit-summary.md) |
| `go test -race -count=1 -tags=integration -json ./test/integration/...` (= `make test-integration`) | 0 | 22 | 0 | 0 | [integration-summary.md](integration-summary.md) |
| `make test-isolation` run 1 of 3 consecutive (with `PA_ISO_JSON`) | 0 | 13 | 0 | 0 | — |
| `make test-isolation` run 2 of 3 consecutive | 0 | 13 | 0 | 0 | — |
| `make test-isolation` run 3 of 3 consecutive | 0 | 13 | 0 | 0 | [isolation-summary.md](isolation-summary.md) |
| `python3 scripts/validate_docs.py` | 0 | — | — | — | PASS line recorded at the end of the run |

Counts are test-level events including subtests. Package-level `skip` entries are packages without test files, not skipped tests. No mandatory test was skipped. The isolation binary is cross-compiled with `CGO_ENABLED=0` and therefore runs **without** `-race` (no linux/arm64 cgo toolchain on the host); the same supervisor logic runs with `-race` in the unit and integration suites. **Correction of an earlier claim.** An earlier version of this index reported 13/13 for `make test-isolation`. An independent re-run of that tree failed twice: `TestPA08_A04_ResourceAbuseBounded/fork_bomb` reported "fork bomb not observed hitting any process limit". The sandbox died (exec 57.8 ms, `WaitPID ... EOF`) before the 20 ms cgroup poll ran, and runsc deleted the cgroup with the sandbox, so the evidence was lost. That 13/13 was therefore not reproducible, and the old oracle depended on timing. Fix: the supervisor now owns a per-instance parent cgroup `/pa-sandbox/<instance>` that holds the quota limits, with the runsc leaf `.../sandbox` below it. Its hierarchical counters (`pids.events`, `pids.peak`, `memory.events`, `memory.peak`, `cpu.stat`) outlive the sandbox. The supervisor reads them at teardown, before it removes the cgroup, and records them in the journal lease and in `Status.Evidence`. It also classifies the DB event reason as `instance_died_pids_limit` or `instance_died_oom`. The fork-bomb test now asserts recorded `pids.events max > 0` and `pids.peak <= quota`; "sandbox died" alone is not accepted. The memory-hog test asserts recorded `memory.events` oom_kill/max > 0 and `memory.peak <= quota`. The host-latency and quota checks are unchanged. After the fix, `make test-isolation` ran **3 consecutive times: exit 0, 13 pass / 0 fail / 0 skip each**. The summary file is from run 3. The isolation JSON files of runs 1-3 are not committed.

All containers and networks created by the runs were removed (`docker ps -a` / `docker network ls` show no `pa-iso-*` or `pa-it-*` objects).

## Measurements (nested dev VM; fork bomb / memory hog rows from the three final runs, others from the earlier final run and consistent with run 3)

Measured inside the dev VM via cgroup v2 files of the sandbox cgroup `/pa-sandbox/<instance>` and `/proc`. These are **not** a PA-23 host capacity profile (PA-23-A05 stays blocked).

| Metric | Value |
|---|---|
| Template build + digest (110.7 MB tree) | 440 ms |
| Offline lease acquire (fence read, journal fsync, DB insert, tmpfs scratch, `runsc run` until running, DB activate) | 62 ms |
| Exec round trip (`id -u`) | 5 ms |
| Idle sandbox memory (cgroup `memory.current` / `memory.peak`) | 51.4 MB / 51.7 MB |
| Idle host RSS of runsc + gofer + sentry processes | 68,152 kB |
| Idle CPU usage since start | 0.125 s |
| CPU spin 2 s at 1000m quota | 1.99 s CPU, memory peak 52.4 MB |
| CPU spin 3 s, two spinners, 500m quota | 1.53 s CPU, 30 throttling periods |
| Scratch `/work` (host tmpfs) | 209,715,200 bytes size (200 MiB cap), 0 used at start |
| Stop (kill + wait + delete + confirm) | 11 ms |
| Output flood cap (64 KiB quota) | 65,536 bytes kept, truncated |
| Wall timeout 3 s exec (+500 ms pipe drain) | 3.56 s until sandbox stopped |
| TTL 3 s orphan (no heartbeat) stopped after | 2.96 s |
| TTL with firewalled DB outage stopped after | 3.10 s |
| SIGKILL of `pa-supervisor` → sandbox processes gone | < 1 ms when first checked |
| Fork bomb (pids 64), recorded at teardown | runs 1/2/3: `pids.events max` 1/1/2, `pids.peak` 64/64/64 (= `pids.max` 64); lease `failed`, reason `instance_died_pids_limit`; host probe worst latency 11/10/11 ms |
| Memory hog 1 GiB (256 MiB quota), recorded at teardown | runs 1/2/3: `memory.events` max 46/59/52, oom_kill 1/1/1; `memory.peak` 268,435,456 (= limit); lease `failed`, reason `instance_died_oom`; host probe worst latency 11 ms |
| Disk fill (32 MiB quota) | single 100 MiB file killed by `RLIMIT_FSIZE` (exit 153, SIGXFSZ); many 8 MiB files stopped by host tmpfs ENOSPC; `/work` usage 33,554,432 bytes |
| nftables drop counter (input from `pah*` veths) after research probes | 8 packets / 452 bytes dropped; forward/output drops 0 |

## Requirement-to-test mapping

All PA-08 criteria remain `pending` (`coverage: partial`) or `blocked` in [traceability.json](../../planning/traceability.json); none is claimed pass. Every criterion has the environment blocker "PA-23 production Linux target host".

| Criterion | Executed tests (all passed) | Remaining gap |
|---|---|---|
| PA-08-A01 | egress `TestPA08_A01_AddrDenyTable`, `..._PrivateDestinationsDenied`, `..._DNSRebindingPinned`, `..._RedirectNotFollowed`; isolation `TestPA08_A01_ResearchOnlyThroughProxy`, `TestPA08_A02_OfflineSandboxHasNoEgress` | production host; Temporal endpoint (W0-02); auth/core tiers (auth disabled); live-DNS rebinding; global IPv6 path |
| PA-08-A02 | isolation `TestPA08_A02_OfflineSandboxHasNoEgress`, `TestPA08_A01_ResearchOnlyThroughProxy`; unit `TestPA08_A02_OfflineFromCreationSpec`, `TestPA08_A02_ResearchGetsIsolatedNetworkCodeNever`; egress `TestAUD08_T1_ConnectTunnelDenied`, `TestAUD08_T1_ProxyEnvironmentIgnored` | production host; packet capture |
| PA-08-A03 | unit `TestPA08_A03_*` (RPC strict decode of image/mounts/privileged/network/command/caps/docker socket/ports, spec privileges, profiles, quota narrowing, stale/halted/unknown fence), `TestPA08_TemplateDigest`; integration `TestPA08_A03_DBLeaseFenceAndConstraints`, `TestPA08_A03_ConcurrentCASSingleWinner`; isolation `TestW0_04a_RunscSmokeAndMeasurements`, `TestW0_04a_TemplateTamperRejected` | production host; systemd unit/template provisioning |
| PA-08-A04 | isolation `TestPA08_A04_ResourceAbuseBounded` (fork bomb, memory hog, disk fill, output flood + wall time, CPU quota; pids/memory oracles from cgroup evidence recorded at teardown); unit `TestPA08_ExecChecks`, `TestPA08_A04_DeathEvidenceRecorded` | production host capacity; long/concurrent abuse; I/O bandwidth |
| PA-08-A05 | isolation `TestPA08_A05_TTLStopsOrphanAndFence`, `TestPA08_A05_KillSupervisorProcess`; integration `TestPA08_A05_SupervisorTTLAndFenceWithRealDB`; unit `TestPA08_A05_*` | production host; systemd restart policy; PA-20 witness integration |
| PA-08-A06 | unit `TestPA08_A06_*`; isolation `TestPA08_A06_WorkspaceEscapesReal` | production host; real PA-17 artifact store |
| PA-08-A07 | none | **blocked**: no Chromium/Playwright under runsc; browser deferred (G2/G4) |
| AUD-08-T1 | egress `TestAUD08_T1_*`, `TestPA08_HTTPSVerifiesHostName`; isolation `TestPA08_A01_ResearchOnlyThroughProxy`, `TestPA08_A05_TTLStopsOrphanAndFence` | production host; packet capture; TLS target in Linux test; path allowlists |
| PA-23-A05 | none (measurements above are dev-VM only) | **blocked**: no target host |

Supporting tests: `TestPA08_LeaseTransitions`, `TestPA08_JournalFailsClosed`, `TestPA08_StopUnconfirmedBlocksNewLeases`, `TestPA08_StopDuringOutageMirrorsLegalTransitions`, `TestPA08_PublicGetHeadAllowed`, `TestPA08_TargetShapeDenied`, `TestPA08_ResponseCapAborts`, `TestPA08_NewRequiresResolver`, `TestPA08_SupervisorConfigStrict`, `TestPA08_UpgradeFromM03PreservesData`, and the updated W0-01c migration inventory/upgrade tests.

## Negative controls

- `TestPA08_A02_OfflineSandboxHasNoEgress` first dials every live target (public, private, any-interface listener, PostgreSQL) **from the host side** and fails if any is unreachable, so sandbox denials are not caused by dead targets.
- Every in-sandbox denial must come from the probe itself (`sbxprobe` prints `error: ...`); a probe that did not run fails the test (`deniedOK`), never passes vacuously. 44 such denials were logged (e.g. `connect: network is unreachable` offline, `i/o timeout` for nftables-dropped host-side ports).
- `TestPA08_A01_ResearchOnlyThroughProxy` ends by deleting the `inet pa_sandbox` nftables table and shows the same lateral TCP connect to the host-side listener then **succeeds** (`NEGATIVE-CONTROL without nftables: tcp 10.231.0.1:9099 -> connected`): the firewall, not the probe, enforces the denial.
- The public GET/HEAD through the proxy returns 200 with the synthetic content, proving the allowed path works.
- `TestPA08_TemplateDigest` / `TestW0_04a_TemplateTamperRejected`: a tampered template is rejected; `TestPA08_A03_DBLeaseFenceAndConstraints`: a drifted profile digest is rejected.
- `TestAUD01_T1_ImportDAGNegativeControl` now also plants a forbidden `internal/sandbox/egress` dependency.

## Findings during the slice

- `runsc state` reports `created` before the init process runs; `Start` now waits for `running` (an early exec otherwise failed with "container not started").
- Under gVisor every sandbox task is backed by host threads of the sentry/systrap stubs, so cgroup `pids.max` bounds host threads: a fork bomb reaches the limit and the **whole sandbox** dies, within tens of milliseconds (the supervisor's local liveness check marks it `failed` and records the cgroup evidence that explains why).
- runsc deletes its own cgroup when the sandbox dies, so any limit evidence must be read from a supervisor-owned parent cgroup (fixed in this slice after an independent re-run failed, see "Commands and results"). Bounded, host unaffected, but a low PID quota can kill legitimate workloads; the default quota is 128 and needs workload measurement.
- `RLIMIT_FSIZE` equal to the disk quota stops single large files before the tmpfs fills; the host tmpfs size bounds the total.
- Killing `runsc exec` does not reliably kill processes it started, so an exec wall timeout stops the whole sandbox (lease `failed`, reason `exec_wall_timeout`).
- An OCI `memory.swap` of 0 left swap unbounded in an early probe; the spec now sets swap equal to the memory limit.

## Blocked: production Linux host (PA-23)

Everything above ran inside Docker Desktop's linuxkit VM on a macOS developer machine, with runsc nested in a privileged container and `systrap` instead of KVM. This is **nested dev-VM evidence**. It does not show: the PA-23 target kernel/distribution, a root-owned systemd supervisor, host-level nftables on the real uplink and LAN, real DNS, global IPv6, KVM platform behaviour, x86_64 (no x86_64 checksum is pinned; `run.sh` exits "BLOCKED" there), or production capacity. Required next: run `make test-isolation` (or an equivalent host-native harness) on the PA-23 target host and record that run as separate evidence. Until then G0 stays blocked for W0-04.

Also blocked or deferred: PA-08-A07 (Chromium/Playwright under runsc; no browser installed), RPC workspace import/export (needs the PA-17 artifact store; returns UNAVAILABLE), the PA-08 `cmd/egressd` split (the proxy runs inside `pa-supervisor` as root in this slice), and the `deployments/systemd` unit.

## Residual risks

- gVisor is not VM-equivalent isolation (threat model); a sentry or host kernel escape bypasses every control here. MicroVM ADR trigger unchanged.
- The egress proxy runs in the root supervisor process; a proxy bug runs with root privileges until it is split into a non-root `egressd`.
- The proxy restricts methods and destination class, not URL semantics: a public GET can still have effects; path allowlists are not implemented.
- Parent-death signalling is tied to the OS thread that started `runsc run`; Go does not normally retire such threads, but a systemd `KillMode=control-group` unit is still required in production.
- Lease state in PostgreSQL may lag the local journal during an outage (by design); readers must treat a non-terminal DB row as "not proven alive".
- Goose version ordering: 00008 is applied before the reserved 00004-00007; see [migration inventory](../../docs/architecture/migration-inventory.md).

## Rollback or forward recovery

The slice adds new packages, a new migration and tests; reverting the W0-04 commit removes them. Schema recovery for 00008 is forward-fix, or the guarded dev-only down migration on databases whose sandbox tables are empty. Sandboxes are disposable; recovery after a supervisor crash is restart + journal reconciliation (verified by `TestPA08_A05_KillSupervisorProcess`). Gate state unchanged.
