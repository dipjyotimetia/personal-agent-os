# Real PostgreSQL integration tests (go test -race -tags=integration)

Command: `go test -race -count=1 -tags=integration -json ./test/integration/...` · exit 0 · image `pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa` started by the harness. See the [index](README.md) for identity and tree state.

Test-level results: 18 pass, 0 fail, 0 skip (18 total, subtests included)

Packages:

- `github.com/dipjyotimetia/personal-agent-os/test/integration`: pass

| Package | Test | Result |
|---|---|---|
| test/integration | `TestAUD01_T1_NegativeConstraints` | PASS |
| test/integration | `TestPA01_A01_DBEnumParity` | PASS |
| test/integration | `TestPA01_A01_DBIdentifierParity` | PASS |
| test/integration | `TestPA01_A03_OneActivePolicyRevision` | PASS |
| test/integration | `TestPA01_A04_AUD01_T1_CrossOwnerFKRejected` | PASS |
| test/integration | `TestPA01_A04_BackupReadOnly` | PASS |
| test/integration | `TestPA01_A04_GrantInventory` | PASS |
| test/integration | `TestPA01_A04_ImmutableRowsProtected` | PASS |
| test/integration | `TestPA01_A04_RuntimeDDLDenied` | PASS |
| test/integration | `TestPA01_A04_WorkerSecretReadsDenied` | PASS |
| test/integration | `TestPA01_PermanentGatesCannotBeEnabled` | PASS |
| test/integration | `TestPA02_OutboxSkipLockedClaims` | PASS |
| test/integration | `TestPA20_InitialFenceHalted` | PASS |
| test/integration | `TestW0_01c_CleanMigrateIdempotent` | PASS |
| test/integration | `TestW0_01c_DevDownGuarded` | PASS |
| test/integration | `TestW0_01c_MigrationMustRunAsMigrator` | PASS |
| test/integration | `TestW0_01c_UpgradeDanglingRefFailsClosed` | PASS |
| test/integration | `TestW0_01c_UpgradeFromM01PreservesData` | PASS |
