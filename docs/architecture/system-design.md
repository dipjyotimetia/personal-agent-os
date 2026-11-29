# System design — V3, consolidated v1.1

Source: [Notion architecture](https://app.notion.com/p/426d336b9d2781539acad9709579079f), [audited specification library](https://app.notion.com/p/427d336b9d2781a8ba06df0e59b25343). This is a consolidated architecture guide; [spec register](../../specs/README.md) and [shared contracts](contracts.md) govern implementation. All features are planned. Design assumptions and proposed defaults are not measurements.

## Goals and scope

A personal single-owner assistant, not a multi-tenant SaaS or a clone of another vendor. Persistent chat, resumable work, research, offline file tasks, versioned knowledge, scoped tools, approvals, scheduled/event work, bounded delegation and reviewed learning. Hosted reasoning + local embeddings initially, local-only mode enforced independently of model quality. No banking/payment/employer access, password-manager bulk, unrestricted admin/shell, public sharing or autonomous policy changes; native apps, voice and demonstration later. Multi-user/stronger adversarial code requires new threat model. No HA guarantee.

## Logical view

```mermaid
flowchart TB
  UI[PWA / CLI / linked channels] --> API[API: auth, requests, approvals]
  API --> DB[(Application PostgreSQL + pgvector)]
  API --> O[Transactional outbox]
  O --> T[Temporal service]
  T --> TD[(Separate Temporal persistence and visibility DBs)]
  T --> W[Workflow and activity worker]
  W --> C[Context / memory / skills]
  C --> DB
  W --> G[Model gateway + budget]
  G --> H[Approved hosted provider]
  G --> L[Verified local inference / embeddings]
  W --> B[Trusted action broker]
  B --> DB
  B --> MCP[Scoped connectors]
  B --> R[Public retrieval sandbox]
  B --> K[Offline code sandbox]
  B --> A[Optional restricted auth browser]
  S[Independent host supervisor] -.-> R
  S -.-> K
  S -.-> A
  B --> F[Immutable artifact store]
  W --> F
  W --> KF[Knowledge factory adapter]
  API --> N[Redacted notification dispatcher via broker]
```

One repository/image, separate roles API (owner identity/request/approval), worker (Temporal, context, gateway), broker (connector credentials, typed action ledger), supervisor (fixed host lifecycle), migration (DDL), backup (restricted snapshot), Temporal service (private DB). Role separation is process/network/DB, not just Go packages. See [threat model](threat-model.md).

## Deployment/network view

```mermaid
flowchart LR
  subgraph core[Private control]
    API[API] --> PG[Postgres]
    W[Worker] --> T[Temporal]
    W --> B[Broker]
  end
  subgraph reader[reader-net]
    R[Public retrieval] --> RP[Controlled public proxy]
  end
  subgraph code[code-net offline]
    C[Code workspace]
  end
  subgraph auth[auth-net optional]
    A[Restricted browser] --> AP[Recipe-specific egress]
  end
  B --> R
  B --> C
  B --> A
  RP --> P[Public sources]
  AP --> D[Approved operations]
  B --> X[Approved connectors]
```

Arrows authorized narrow RPC, not unrestricted reachability. Host firewall, separate networks/proxies, no cross-forwarding, no sandbox published ports, no host/LAN/metadata/direct DNS, validate real destination incl IPv6/redirect. Public controlled GET/HEAD, offline render unless actual application-layer enforcement proven; GET can still have effects (residual risk). Private code always offline; dependency acquisition separate public lease. Auth browser optional G4 reviewed recipes/human takeover, no generic click/type/CDP/shell. Supervisor independent TTL and halt. Credentialed MCP outside sandboxes. Tailscale HTTPS private access plus app passkeys. Single Ubuntu host initially, optional GCE VM same stack; no public DB/Temporal. Separate app/Temporal persistence and visibility schemas/roles on PostgreSQL. Supported versions after G0. Existing 32GB/6C12T host assumption: planning allocations OS 4GB, DB/Temporal 4GB, Go 2GB, browsers 6GB, optional local 8GB, headroom 8GB; not benchmarked. No hardware purchase before actual profile. GPU/local inference optional. Backups daily encrypted off-host; key escrow separate; coordinated database + Temporal + artifact + Git manifest.

## Execution ownership

Direct = persisted no-tool response, workflow = approved deterministic skill steps, autonomous = bounded plan/act/observe. Temporal sole durable orchestration; root run+outbox transaction, dispatcher starts stable ID; child rows only parent child API; routine trigger creates root outbox; no second engine. App DB owns content, policy, actions, approvals, memory and projections. Activities perform I/O; workflow deterministic, ID-only history, stable step/action IDs across retries and Continue-As-New. ID-only approval wakeups query DB. One barrier advances step. Unknown external effect persists independently of run. Cancellation stops new work but not necessarily accepted external action.

```mermaid
sequenceDiagram
  actor O as Owner
  participant W as Workflow
  participant B as Broker
  participant P as App DB
  participant X as External service
  W->>B: Propose typed operation
  B->>P: Immutable action and approval request
  O->>P: Exact action approval with passkey when needed
  P-->>W: ID-only wakeup
  W->>B: Dispatch action ID
  B->>P: Atomic consume + claim + attempt + audit/outbox
  B->>X: External I/O after commit
  alt Definitive evidence
    X-->>B: Result
    B->>P: Confirmed or rejected
  else Ambiguous
    B->>P: Unknown, no blind retry
    W->>B: Read-only observation
  end
```

Policy checked at proposal, claim and pre-I/O; action digest covers actual destination/body/attachment/version/preconditions/fence. Random single-use WebAuthn challenge bound to exact approval revision, one authorization per attempt. Unknown cannot directly dispatch; optional provider-specific idempotent retry only fresh exact approval and proven key validity, otherwise manual review or new authorized operation after proof no effect. Broker owns dispatch. Internal privileged actions consume approval with domain CAS. No external I/O in DB transaction. See PA-05–07.

## Information flow, memory and learning

Independent integrity, confidentiality, residency and authority; monotonic taint via actual provenance; missing labels deny. Public reader receives public only; local-only cannot reach hosted model, reviewer, embed, telemetry, notification, remote factory or child. Exact reviewed release grant, never implicit downgrade. Credentials never in any model. Immutable owner-scoped artifact refs, context DAG, safe rendering. Memory working, episodic, semantic, procedural, knowledge, reflective and relationship layers. PostgreSQL FTS + exact pgvector scoped filtering before rank; local embeddings versioned, quarantine and review; tombstones block recall immediately, purge and backup retention explicit. Skills immutable approved Git digest + DB active pointer; learning proposals use evidence, paired held-out eval and owner approval; no automatic instruction/policy elevation.

```mermaid
flowchart LR
  E[Verified run evidence / feedback] --> I[Normalize labels and provenance]
  I --> D[Detect gaps and reusable procedures]
  D --> P[Candidate proposal]
  P --> V[Evaluate against frozen baseline]
  V --> O[Owner review]
  O --> C[Atomic approved head publication]
  C --> R[Scoped recall]
  V --> Q[Quarantine if failed / inconclusive]
  R --> E
```

Knowledge factory adapter actual repository contract/license unverified. Do not invent APIs. Source ingestion cursor and revisions atomic; missing source during outage not deletion. One publication authority PA-13; remote mutation ledger/receipt before active pointer. Proactive suggestions opt-in, bounded, no automatic actions. Model gateway one provider first, native adapters, local-only strict; unknown charges held, child earmarks count once, global slots. OpenTelemetry safe metadata + application audit hash chain and independent anchor. See PA-12–22.

## User surfaces and operations

PWA REST + committed SSE event cursor, volatile provisional tokens reset, full action inspection, passkey bootstrap, memory/skill review, run viewer and unknown resolution. Telegram polling/Slack socket mode optional low-risk requests and redacted opaque-link notifications via broker; no privileged chat approval. Webhooks off default, HMAC/time/replay/rate bounds. Routines Temporal Schedules plus application overlap for actual agent lifetime; Melbourne IANA default, 15m catch-up, no restore catch-up. Artifacts immutable digest storage, safe AST not executable MDX. Halt independent of API: revoke leases, block new dispatch, stop processes, pause schedules; already-issued request may succeed. Restore actual network isolation, independent monotonic witness outside restored DB, new epoch, old grants/outbox quarantine, read-only then separately authorized mutation enable. See PA-20 and [runbook](../runbooks/recovery.md).

## Roadmap and evaluation

G0 mock external effect, real isolation/replay/restore evidence; G1 chat/model/privacy; G2 public tools/files; G3 memory/skills; G4 scoped OAuth and typed actions; G5 proactive/delegation and real 14-day observation; G6 factory + evaluated learning. Deterministic safety gates all pass, zero forbidden sinks/effects in corpus, blocked/skipped not pass; quality paired held-out, thresholds proposed. No measured timings, costs, provider support or production security claim. [Release gate matrix](../../planning/release-gates.md), [open decisions](../../planning/open-decisions.md).
