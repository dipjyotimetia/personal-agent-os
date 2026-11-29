Test-level results: 98 pass, 0 fail, 0 skip (98 total, subtests included)

Packages:

- `github.com/dipjyotimetia/personal-agent-os/cmd/pa-migrate`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/internal/archtest`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/contracts`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/policy`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/policy/policytest`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/runtime`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/runtime/runtimetest`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/internal/store`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/systemstate`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/migrations`: no test files (not a skipped test)

| Package | Test | Result |
|---|---|---|
| internal/archtest | `TestAUD01_T1_FixtureScanNegativeControl` | PASS |
| internal/archtest | `TestAUD01_T1_ImportDAG` | PASS |
| internal/archtest | `TestAUD01_T1_ImportDAGNegativeControl` | PASS |
| internal/archtest | `TestAUD01_T1_SyntheticFixturesOnly` | PASS |
| internal/archtest | `TestW0_01d_ConfigSchemaDraftGuards` | PASS |
| internal/contracts | `FuzzParseUUID` | PASS |
| internal/contracts | `FuzzParseUUID/seed#0` | PASS |
| internal/contracts | `FuzzParseUUID/seed#1` | PASS |
| internal/contracts | `FuzzParseUUID/seed#2` | PASS |
| internal/contracts | `FuzzParseUUID/seed#3` | PASS |
| internal/contracts | `FuzzParseUUID/seed#4` | PASS |
| internal/contracts | `FuzzTargetValidate` | PASS |
| internal/contracts | `FuzzTargetValidate/seed#0` | PASS |
| internal/contracts | `FuzzTargetValidate/seed#1` | PASS |
| internal/contracts | `FuzzTargetValidate/seed#2` | PASS |
| internal/contracts | `FuzzTargetValidate/seed#3` | PASS |
| internal/contracts | `TestAUD01_T1_AuthContextValidate` | PASS |
| internal/contracts | `TestAUD01_T1_DecodeStrictAcceptsValid` | PASS |
| internal/contracts | `TestAUD01_T1_DecodeStrictErrorsLeakNoPayload` | PASS |
| internal/contracts | `TestAUD01_T1_DecodeStrictRejects` | PASS |
| internal/contracts | `TestAUD01_T1_DecodeStrictTooLarge` | PASS |
| internal/contracts | `TestAUD01_T1_InvalidScopeRejected` | PASS |
| internal/contracts | `TestAUD01_T1_UUIDGenerated` | PASS |
| internal/contracts | `TestAUD01_T1_UUIDStrictParse` | PASS |
| internal/contracts | `TestAUD01_T1_ZeroUUIDRejected` | PASS |
| internal/contracts | `TestCapabilityLease` | PASS |
| internal/contracts | `TestDecodeStrictPolicyInputAndScope` | PASS |
| internal/contracts | `TestDigestText` | PASS |
| internal/contracts | `TestErrorContract` | PASS |
| internal/contracts | `TestPA01_A01_EnumStrictText` | PASS |
| internal/contracts | `TestPA01_A01_StaleFence` | PASS |
| internal/contracts | `TestPA01_A01_UnknownLabelDenied` | PASS |
| internal/contracts | `TestPA01_A01_UnknownTargetRejected` | PASS |
| internal/contracts | `TestPA01_A02_ForgedAdminPrincipalNotDecodable` | PASS |
| internal/contracts | `TestPA04_A01_JoinAssociative` | PASS |
| internal/contracts | `TestPA04_A01_JoinExhaustiveProperties` | PASS |
| internal/contracts | `TestPA04_A01_JoinQuick` | PASS |
| internal/contracts | `TestPA04_A01_JoinSourceUnionSortedDedup` | PASS |
| internal/contracts | `TestPA04_DeriveNeverGainsAuthority` | PASS |
| internal/contracts | `TestPA15_ScopeIntersect` | PASS |
| internal/contracts | `TestRefValidate` | PASS |
| internal/contracts | `TestStepKey` | PASS |
| internal/contracts | `TestUUIDV7Timestamp` | PASS |
| internal/policy | `TestBaselineAllowed` | PASS |
| internal/policy | `TestConcurrentDecideRace` | PASS |
| internal/policy | `TestNewReferenceAuthorizerRequiresDeps` | PASS |
| internal/policy | `TestPA01_A01_DenyDominanceExhaustive` | PASS |
| internal/policy | `TestPA01_A01_DenyDominanceQuick` | PASS |
| internal/policy | `TestPA01_A01_DenyTable` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/capability_not_in_scope` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/digest_mismatch` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/empty_scope` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/expired_scope` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/invalid_target` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/label_downgrade_hint` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/missing_label` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/negative_fence` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/owner_mismatch` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/resource_not_scope` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/stale_fence_epoch` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/stale_fence_halt` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/stale_policy` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/unknown_label` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/unknown_owner_auth` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/unknown_ref` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/unknown_target` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/zero_auth_time` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/zero_capability` | PASS |
| internal/policy | `TestPA01_A01_DenyTable/zero_run` | PASS |
| internal/policy | `TestPA01_A01_InitialFenceHaltedDenies` | PASS |
| internal/policy | `TestPA01_A01_MutationDisabledAfterReadOnlyResume` | PASS |
| internal/policy | `TestPA01_A01_StaleFenceDenied` | PASS |
| internal/policy | `TestPA01_A01_UnknownLabelDenied` | PASS |
| internal/policy | `TestPA01_A01_ZeroInputDenied` | PASS |
| internal/policy | `TestPA01_A02_ForgedPrincipalDenied` | PASS |
| internal/policy | `TestPA01_A03_DisabledGateDenied` | PASS |
| internal/policy | `TestPA01_A03_PermanentGatesNeverEnable` | PASS |
| internal/policy | `TestPA01_A03_UnavailablePolicyDenied` | PASS |
| internal/policy | `TestPA04_LabelsBoundToRule` | PASS |
| internal/policy | `TestRuleCombination` | PASS |
| internal/policy/policytest | `TestFakesDefaultSafe` | PASS |
| internal/runtime | `TestPA02_A03_DecidedBeforeBarrierAndTimerExpiry` | PASS |
| internal/runtime | `TestPA02_A03_DuplicateAndOutOfOrderSignalsAdvanceOnce` | PASS |
| internal/runtime | `TestPA02_A04_CancelPausedWhileHalted` | PASS |
| internal/runtime | `TestPA02_A04_CancelRequestedInDBBeforeStart` | PASS |
| internal/runtime | `TestPA02_A04_CancelWaitingApproval` | PASS |
| internal/runtime | `TestPA02_A04_CancelWaitingReconciliationUnknownNotRetried` | PASS |
| internal/runtime | `TestPA02_A05_ContinueAsNewCarriesLogicalIDs` | PASS |
| internal/runtime | `TestPA02_A05_ContinueAsNewOnSDKSuggestion` | PASS |
| internal/runtime | `TestPA02_A05_ReplayNegativeControlThreshold` | PASS |
| internal/runtime | `TestPA02_A05_ReplayRecordedHistories` | PASS |
| internal/runtime | `TestPA02_A05_WorkflowSourceDeterminism` | PASS |
| internal/runtime | `TestPA02_ErrorResultKeepsTypedError` | PASS |
| internal/runtime | `TestPA02_HaltedPausesAndResumesOnlyWhenFenceOpen` | PASS |
| internal/runtime | `TestPA02_HappyPathCommitsEachStepOnce` | PASS |
| internal/runtime | `TestPA02_InvalidInputRejected` | PASS |
| internal/store | `TestW0_01c_EmptyDSNRejected` | PASS |
| internal/store | `TestW0_01c_MigrationInventory` | PASS |
