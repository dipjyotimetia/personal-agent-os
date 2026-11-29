Test-level results: 159 pass, 0 fail, 0 skip (159 total, subtests included)

Packages:

- `github.com/dipjyotimetia/personal-agent-os/cmd/pa-migrate`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/cmd/pa-supervisor`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/actionledger`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/approvals`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/internal/approvals/approvalstest`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/internal/archtest`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/audit`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/broker`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/broker/effecttest`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/canonical`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/capabilities`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/contracts`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/outbox`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/internal/policy`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/policy/policytest`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/reconciliation`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/internal/runtime`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/runtime/runtimetest`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/internal/sandbox`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/sandbox/egress`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/store`: pass
- `github.com/dipjyotimetia/personal-agent-os/internal/systemstate`: no test files (not a skipped test)
- `github.com/dipjyotimetia/personal-agent-os/migrations`: no test files (not a skipped test)

| Package | Test | Result |
|---|---|---|
| cmd/pa-supervisor | `TestPA08_SupervisorConfigStrict` | PASS |
| internal/actionledger | `TestPA06_A05_DigestCoversEveryBoundField` | PASS |
| internal/actionledger | `TestPA06_CanonicalRoundTripAndTamper` | PASS |
| internal/actionledger | `TestPA06_IdempotencyKeyStableAndSecretFree` | PASS |
| internal/actionledger | `TestPA06_StateMachineNegativeControl` | PASS |
| internal/actionledger | `TestPA06_StateMachineNoBlindRetry` | PASS |
| internal/archtest | `TestAUD01_T1_FixtureScanNegativeControl` | PASS |
| internal/archtest | `TestAUD01_T1_ImportDAG` | PASS |
| internal/archtest | `TestAUD01_T1_ImportDAGNegativeControl` | PASS |
| internal/archtest | `TestAUD01_T1_SyntheticFixturesOnly` | PASS |
| internal/archtest | `TestW0_01d_ConfigSchemaDraftGuards` | PASS |
| internal/audit | `TestPA18_AuditChainTamperDetected` | PASS |
| internal/audit | `TestPA18_AuditSafeMetadataOnly` | PASS |
| internal/broker | `TestPA05_CredentialNeverFormatted` | PASS |
| internal/broker | `TestPA05_StepMarkerDeterministic` | PASS |
| internal/broker/effecttest | `TestPA19_A02_IndependentEffectRecorderFaultMatrix` | PASS |
| internal/broker/effecttest | `TestPA19_A02_NonIdempotentProviderNegativeControl` | PASS |
| internal/canonical | `TestPA06_CanonicalEncodingDeterministic` | PASS |
| internal/canonical | `TestPA06_CanonicalEncodingRFC8785Subset` | PASS |
| internal/canonical | `TestPA06_CanonicalEncodingRejectsUnsupported` | PASS |
| internal/capabilities | `TestPA05_A01_ManifestDriftDetected` | PASS |
| internal/capabilities | `TestPA05_A02_LocalSideEffectNotDowngradable` | PASS |
| internal/capabilities | `TestPA05_A07_ArgsStrictAndBounded` | PASS |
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
| internal/sandbox | `TestPA08_A02_OfflineFromCreationSpec` | PASS |
| internal/sandbox | `TestPA08_A02_ResearchGetsIsolatedNetworkCodeNever` | PASS |
| internal/sandbox | `TestPA08_A03_ProfilesFixedAndSafe` | PASS |
| internal/sandbox | `TestPA08_A03_QuotaOnlyNarrows` | PASS |
| internal/sandbox | `TestPA08_A03_RPCRejectsArbitraryImageMountPrivilege` | PASS |
| internal/sandbox | `TestPA08_A03_RequestRejections` | PASS |
| internal/sandbox | `TestPA08_A03_SpecHasNoPrivilegeOrHostAccess` | PASS |
| internal/sandbox | `TestPA08_A03_StaleFenceDenied` | PASS |
| internal/sandbox | `TestPA08_A03_StaleFenceOnHeartbeatKills` | PASS |
| internal/sandbox | `TestPA08_A04_DeathEvidenceRecorded` | PASS |
| internal/sandbox | `TestPA08_A05_HaltStopsAllWithoutDB` | PASS |
| internal/sandbox | `TestPA08_A05_HeartbeatExtendsUntilDeadline` | PASS |
| internal/sandbox | `TestPA08_A05_LocalTTLStopsOrphanWithoutDB` | PASS |
| internal/sandbox | `TestPA08_A05_NoNewLeaseOnDBFailure` | PASS |
| internal/sandbox | `TestPA08_A05_RenewDuringOutageNotExtended` | PASS |
| internal/sandbox | `TestPA08_A05_RestartReconciles` | PASS |
| internal/sandbox | `TestPA08_A06_ExportLabelsAndCap` | PASS |
| internal/sandbox | `TestPA08_A06_ExportRejectsEscapes` | PASS |
| internal/sandbox | `TestPA08_A06_ImportSizeCap` | PASS |
| internal/sandbox | `TestPA08_A06_ImportVerifiesOwnerDigestAndSize` | PASS |
| internal/sandbox | `TestPA08_A06_NoWorkspaceAfterLeaseEnds` | PASS |
| internal/sandbox | `TestPA08_ExecChecks` | PASS |
| internal/sandbox | `TestPA08_JournalFailsClosed` | PASS |
| internal/sandbox | `TestPA08_LeaseTransitions` | PASS |
| internal/sandbox | `TestPA08_StopDuringOutageMirrorsLegalTransitions` | PASS |
| internal/sandbox | `TestPA08_StopUnconfirmedBlocksNewLeases` | PASS |
| internal/sandbox | `TestPA08_TemplateDigest` | PASS |
| internal/sandbox/egress | `TestAUD08_T1_ConnectTunnelDenied` | PASS |
| internal/sandbox/egress | `TestAUD08_T1_DialPinnedRejectsPrivate` | PASS |
| internal/sandbox/egress | `TestAUD08_T1_ProxyEnvironmentIgnored` | PASS |
| internal/sandbox/egress | `TestAUD08_T1_RequestBodyDenied` | PASS |
| internal/sandbox/egress | `TestAUD08_T1_ResolverOutageFailsClosed` | PASS |
| internal/sandbox/egress | `TestAUD08_T1_UnsafeMethodsDenied` | PASS |
| internal/sandbox/egress | `TestAUD08_T1_WebSocketUpgradeDenied` | PASS |
| internal/sandbox/egress | `TestPA08_A01_AddrDenyTable` | PASS |
| internal/sandbox/egress | `TestPA08_A01_DNSRebindingPinned` | PASS |
| internal/sandbox/egress | `TestPA08_A01_PrivateDestinationsDenied` | PASS |
| internal/sandbox/egress | `TestPA08_A01_RedirectNotFollowed` | PASS |
| internal/sandbox/egress | `TestPA08_HTTPSVerifiesHostName` | PASS |
| internal/sandbox/egress | `TestPA08_NewRequiresResolver` | PASS |
| internal/sandbox/egress | `TestPA08_PublicGetHeadAllowed` | PASS |
| internal/sandbox/egress | `TestPA08_ResponseCapAborts` | PASS |
| internal/sandbox/egress | `TestPA08_TargetShapeDenied` | PASS |
| internal/store | `TestW0_01c_EmptyDSNRejected` | PASS |
| internal/store | `TestW0_01c_MigrationInventory` | PASS |
