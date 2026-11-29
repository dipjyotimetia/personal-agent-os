# Shared contracts — normative V1.1

This file resolves cross-module definitions. Individual PA files own domain tables/interfaces; do not generate a second type or schema where one already exists. Go blocks are semantic sketches only; compile and generate exact OpenAPI/RPC/SQL during W0-01. If contract cannot be implemented, propose ADR and block affected task.

## Canonical types and ownership

```go
// internal/contracts (PA-01)
type UUID [16]byte // choose one vetted Go UUID representation in W0-01; zero invalid except explicit optional pointer
// Enum values defined below; strict decoding, no unknown fallback.
type LabelEnvelope struct {
 Integrity Integrity; Confidentiality Confidentiality; Residency Residency
 SourceIDs []UUID // PA-04 context_items IDs, not blob hashes
 Tainted bool
}
type Ref struct { ID UUID; Digest [32]byte; Labels LabelEnvelope } // PA-17 owner-scoped artifact ID; verify stored digest and labels
 type Principal struct { OwnerID,SubjectID UUID; Role,Channel string }
 type AuthContext struct { Principal Principal; SessionID UUID; AuthenticationMethod string; AuthTime time.Time; UVVerified bool }
 type Fence struct { RestoreEpoch,HaltGeneration int64 }
 type StepKey struct { RunID UUID; StepNo int32 }
 type Target struct { Origin,Path,Method,Operation,ResourceID string }
 type Scope struct { OwnerID UUID; AccountID *UUID; ResourceIDs []string; Purpose string; CapabilityIDs []UUID; Deadline time.Time }
 type CapabilityLease struct { ID,OwnerID,RunID,CapabilityID UUID; ActionID,AccountID *UUID; Version int64; Scope Scope; Fence Fence; IssuedAt,ExpiresAt time.Time; RevokedAt *time.Time }
 type DomainError struct { Code string; Retryable bool; CorrelationID UUID; SafeMessage string }
```

Use actual auth middleware/server DB, never accept a caller/model-authored principal, scope, fence, label, lease or approval receipt as proof of authority. Scope intersection empty denies. Target normalized exact typed origin/resource/path/method/op, no arbitrary model endpoints. Ref contains identity not raw bytes. Verify owner/label/digest before sink. One owner in prod, test two synthetic owners. `Effect` = deny/ask/allow, deny dominates. `ActionState` PA-06; `ApprovalReceipt` PA-07; `Reservation` PA-18; `ToolProposal` PA-05; `PublicationRequest` PA-13. DBTX shared transaction abstraction in store; no hidden nested commits. `Usage` PA-03 and `UsageReceipt` PA-18 share actual nullable micro-USD/evidence; unknown not zero. RPC role auth mTLS or protected Unix socket; service roles cannot forward unverified owner identity. Wire schemas versioned strict JSON/protobuf, reject unknown fields where safety-sensitive.

## Label and source conventions

Integrity system_controlled/owner_confirmed/derived/untrusted, confidentiality public/personal/confidential/restricted (ordered), residency hosted_allowed/local_only (restrictive join); authority policy/owner_instruction/approved_skill/data. Missing label deny. Taint iff untrusted ancestor or explicit taint; join actual inputs, no model-supplied source erasure; derived output never gains instruction authority. Owner review creates new linked record. Artifact IDs are owner-scoped content refs, context item IDs point to actual consumed artifacts and DAG lineage; no global hash authorization. PA-04 exact release grant bound digest/sink/account/purpose/approval/fence/expiry; never overrides credential or disabled-target ban.

## Architecture invariants

| ID | Invariant |
|---|---|
| INV-01 | Model, tool, child, persona and skill cannot widen authority. |
| INV-02 | Public research/offline code/authenticated browser isolated; no private credentials in research or code; no general shell in auth. |
| INV-03 | Independent integrity/confidentiality/residency and provenance propagate; missing denies transfer. |
| INV-04 | Every mutation, sensitive disclosure or privileged config typed and locally authorized at dispatch. |
| INV-05 | No blind retry of unknown external effect; external idempotency only provider-specific evidence. |
| INV-06 | Exact immutable single-attempt authorization, expiry and current preconditions/fence. |
| INV-07 | Credentials never model-visible; protected data obey sink/residency. |
| INV-08 | Delegation narrows scope/deadline/budget; results cannot grant authority. |
| INV-09 | Only reviewed immutable revisions become active instructions/skills/policy. |
| INV-10 | Halt/restore checked at dispatch; startup safe, independent witness, no old mutation replay. |
| INV-11 | Atomic budget reserve before paid call/child; unknown charges held, actual recorded. |
| INV-12 | Evidence distinguishes requested, approved, attempted, confirmed, rejected, unknown and cancelled. |

## Persistence and state

UTC timestamptz, IDs uuid, revisions bigint >=1, bytea SHA-256 length 32, explicit nullable only, money int64 micro-USD checked arithmetic. `PK/FK/UNIQUE/CHECK` shorthand in PA schemas: types omitted for conventional columns are finalized during W0-01; UUID for *_id/*_ref unless explicitly external string/text/digest, `*_at` timestamp, `revision` bigint, enums text CHECK, JSON structures jsonb schema validated. Every owner-scoped row owner_id NOT NULL and composite unique(owner_id,id), FK including owner; global/host tables explicitly exempt (blobs, immutable pricing/version registry, system fence, infrastructure metadata), typed polymorphic references validated transactionally. Runtime roles no DDL; migration identity separate; SQL parameterized. One table owner in [migration map](migrations.md). Deferred FKs added/validated after target exists, never disable globally.

All mutable writes CAS or row locks. DB authoritative for content/approval/action/policy; Temporal for execution. Root run + outbox atomically, child only parent API, routine trigger root outbox. Event envelope: event_id UUID, schema_version int, owner_id, aggregate_id, revision, correlation_id, occurred_at UTC, payload_ref, label envelope; no raw secrets. Outbox lease SKIP LOCKED; external I/O outside transaction; inbox unique consumer/event. Notifications are external typed effects. App idempotency key bound principal+operation+request digest; same returns pending/original, changed conflict; ledger identities stable beyond retention. UI committed event seq per session; volatile stream separate.

## Action protocol

Action key (run,step,ordinal) assigned from committed model response; stable provider key per account/action. Canonical encoding versioned RFC8785 supported subset, immutable digest includes owner/run/step/action ID, tool version/account/target, args+sorted attachments, preconditions, policy/fence/expiry. State: proposed -> awaiting_approval -> authorized -> dispatching -> confirmed/rejected/unknown; denied/expired/cancelled preclaim; unknown -> manual_review/confirmed/rejected; optional retry_authorized only fresh exact attempt approval and proven provider idempotency key retention, same digest and current fence, disabled initially. No unknown directly dispatch. Action outcome confirmed/rejected requires external evidence (rejected definitive no effect); unknown attempt ID/reason. `approval(action_id,authorization_revision)` unique; receipt not bearer. Lock order system fence -> action -> approval -> audit head/outbox; consume exact approval and required release grant and claim/attempt/audit/outbox atomically. `FlowGuard.ConsumeReleaseTx` and `BudgetLedger.ReserveTx` join the supplied application transaction; `AuditAppender.AppendTx` likewise. No nested commits. Internal privileged action exact approval consumed atomically with domain CAS and action outcome. No network within DB transaction. Recheck fence before I/O; cannot undo remote accepted request. PA-06/07 govern precise retry/expiry. Reconciliation read-only; compensation new authorized action.

## Budget and recovery

Gateway owns reservation per stable ModelCallKey. Earmark once outer scopes; child suballocate under parent lock; unknown held; actual overrun recorded. UTC day periods, outstanding exposure cap and global 2 model slots. Fail closed on budget/audit unavailable. No provider hard-cap promise. PA-20 independent signed/HMAC monotonic witness outside restored DB; fail closed on mismatch, old action/outbox quarantine, explicit read-only then mutation resume; PA-08 local supervisor hard TTL.

## Error contract

INVALID 400, UNAUTHENTICATED 401, FORBIDDEN 403, NOT_FOUND 404, CONFLICT 409, EXPIRED 410, HALTED 423, BUDGET_EXCEEDED 429, RETRYABLE/UNAVAILABLE 503. UNKNOWN_EFFECT is durable outcome returned in action representation (not automatic retry); never infer success from model text. No sensitive payload/error details. Bounded retry only known safe operations and evidence; retryable transport error is not proof mutation didn't occur.

## Proposed defaults requiring measurement or review

One owner, 2 global model slots, 1 active browser per environment, depth 1/3 total child runs, background approval 30m/interactive 24h/challenge 5m, code/research TTL 5m heartbeat 30s, routine overlap SKIP and 15m catch-up no restore catch-up, 3 consecutive failures auto-pause, 3 suggestions/day and 7-day cooldown, exact vector initially, RRF top 30 k60 limit10, file 50MiB/expanded 200MiB, RPO24h/RTO4h, monthly drill. Money limits and actual approved accounts chosen by owner. Gates default false. Payment/bank/employer/password-manager bulk disabled. No public sharing in initial release. No license activated yet.
