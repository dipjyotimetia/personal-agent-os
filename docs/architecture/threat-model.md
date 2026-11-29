# Threat model and trust boundaries

Single-owner personal platform. Assets: owner identity/passkeys, session cookies, connector/provider credentials, private files and memory, approved skill/policy revisions, action evidence, budget and independent recovery witness. Attackers: indirect prompt injection, malicious web/email/file/MCP/dependency, spoofed chat, compromised worker, concurrent/crashed process, network attacker, compromised host/root (residual). Model is untrusted proposer. Owner-authenticated content can still contain quoted untrusted text. Data authority separate from confidentiality. Default deny for unknown label/scope/target/policy/fence.

| Threat | Enforcement | Evidence owner |
|---|---|---|
| Confused deputy / injection | Typed manifest, taint, exact approval, data authority, no model role | PA-01/04/05/07/19 |
| Exfiltration by hosted model, reviewer, child, notify, factory | Sink-specific checks, local-only, exact release grant, opaque links | PA-03/04/15/16/18/21 |
| Lateral movement / SSRF / DNS rebinding | Actual host firewall, separate profiles, actual destination pin, method/path control, no direct DNS | PA-08/09/10 |
| Credential/session theft | Broker-only personal tokens, role separation, AEAD, no shell/auth sharing, human login | PA-09/11 |
| Approval replay/TOCTOU | Random challenge, exact digest/revision/fence, atomic consume, recheck | PA-06/07 |
| Duplicate external mutation | Stable logical key, claim before I/O, unknown/read-only reconciliation | PA-02/06 |
| Corrupt memory or skill | Provenance, quarantine, approved immutable head, revoke overlay | PA-04/12/13/21/22 |
| Malicious UI/artifact | Safe AST, offline parser, owner-scoped refs, no MDX/JS or beacons | PA-16/17 |
| Cost exhaustion | Reserve before I/O, hierarchical allocation, global slot, bounded routines | PA-03/14/15/18 |
| Restore replay | Independent authenticated witness, isolated restore, quarantine stale outbox and grants | PA-20 |
| False release evidence | Negative controls, actual Linux tests, independent effect/sink recorder, pinned evidence | PA-19/23 |
| Host/root compromise | Least privilege, scoped keys, encrypted off-host backup; no claim host-proof | PA-01/08/11/20 |

## Role matrix

| Role | Permitted | Forbidden |
|---|---|---|
| API | Auth/session, request/approval, authorized projections | Connector decrypt, Docker socket, direct external mutation |
| Worker/gateway | Workflow/activities, context, model endpoint key, budget | Personal token, arbitrary connector dispatch, privileged shell |
| Broker | Typed ledger claim, connector transport, scoped leases | Authority expansion, unrestricted host mounts, direct policy edit |
| Supervisor | Fixed template lifecycle, hard TTL, halt | Generic caller-supplied host commands/images/mounts |
| Sandbox | Assigned profile only, scoped artifact I/O | Core/LAN/metadata, other profiles, credentials in research/code |
| Migration | DDL during controlled deployment | Runtime service identity |
| Backup | Coordinated encrypted snapshot, witness/restore runbook | Replaying live external operations |
| Temporal | Private orchestration DB/namespace | Business authorization, raw secret/prompt history |

## Residual risks

Public GET can have effects; controlled retrieval not universal read-only. Authenticated site scripts may mutate state; no automation if effect not bounded/observable, human takeover separate. gVisor does not guarantee VM-equivalent isolation; host/root compromise can bypass local controls. LLM behavior probabilistic; deterministic policy, negative tests and independent evidence reduce not eliminate risk. External API accepted action cannot necessarily be reversed, provider charge may exceed estimate, revocation may fail remotely. Independent witness must itself be protected; compromised host plus off-host anchor remains residual. Backup retention means deletion not instant everywhere. Multi-user, adversarial arbitrary code, public sharing or payment requires new ADR/threat model; disabled baseline.

Invariant-to-test mapping and per-invariant residual risks: [invariant test matrix](invariant-test-matrix.md) (PA-01-A05, partial).
