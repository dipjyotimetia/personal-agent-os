Test-level results: 35 pass, 0 fail, 0 skip (35 total, subtests included)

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
| test/integration | `TestPA02_A01_AmbiguousStartReconciled` | PASS |
| test/integration | `TestPA02_A01_CrashAfterCommitBeforeStartOneWorkflow` | PASS |
| test/integration | `TestPA02_A01_RootRunOutboxAtomic` | PASS |
| test/integration | `TestPA02_A02_CrashAfterResponseCommitBeforeAck` | PASS |
| test/integration | `TestPA02_A02_UnknownAttemptNotResent` | PASS |
| test/integration | `TestPA02_A03_ConcurrentStepCompletionCAS` | PASS |
| test/integration | `TestPA02_A03_DuplicateSignalNoDoubleStep` | PASS |
| test/integration | `TestPA02_A04_CancelQueuedBeforeDispatch` | PASS |
| test/integration | `TestPA02_A04_CancelWaitingApprovalAndRunning` | PASS |
| test/integration | `TestPA02_A04_HaltPausesThenCancelOrResume` | PASS |
| test/integration | `TestPA02_A05_ContinueAsNewPreservesIDsAndApprovals` | PASS |
| test/integration | `TestPA02_A05_ReplayNegativeControl` | PASS |
| test/integration | `TestPA02_A06_DBOutageFailsClosed` | PASS |
| test/integration | `TestPA02_A06_HistoryHasNoContent` | PASS |
| test/integration | `TestPA02_A06_TemporalOutageNoBypass` | PASS |
| test/integration | `TestPA02_DispatchFenceAndChildRules` | PASS |
| test/integration | `TestPA02_OutboxSkipLockedClaims` | PASS |
| test/integration | `TestPA20_InitialFenceHalted` | PASS |
| test/integration | `TestW0_01c_CleanMigrateIdempotent` | PASS |
| test/integration | `TestW0_01c_DevDownGuarded` | PASS |
| test/integration | `TestW0_01c_MigrationMustRunAsMigrator` | PASS |
| test/integration | `TestW0_01c_UpgradeDanglingRefFailsClosed` | PASS |
| test/integration | `TestW0_01c_UpgradeFromM01PreservesData` | PASS |
| test/integration | `TestW0_02a_TemporalProductionShape` | PASS |
