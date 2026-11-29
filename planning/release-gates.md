# Release gates — evidence, not milestones alone

All gates currently blocked pending implementation evidence. Gate activation is owner-reviewed PA-01/07; exact commit/image/config/schema/spec and policy/fixture revisions, actual environment and test observations required. Relevant change invalidates evidence. No mandatory skipped/blocked test passes. No real external writes/credentials in CI. Negative controls and independent mock effect/sink recorder. See [PA-19](../specs/PA-19.md) and [PA-23](../specs/PA-23.md).

| Gate | Required slices | Exit evidence / allowed scope |
|---|---|---|
| G0 | W0-01–06, PA-01/02/04/05/06/07/08/18/19/20/23 foundations + early identity/bot/artifacts | Actual Temporal/Postgres compatibility/replay, real Linux isolation/Chromium and quotas, independent mock commit+timeout, approval replay denied, atomic budget/labels/halt, isolated restore, measured profile. No live personal credentials. |
| G1 | PA-02/03/04/07 login/16/18 + PA-11 scoped provider deploy key | Real passkey bootstrap, one hosted adapter, local-only canary no hosted call, committed SSE reconnect, cancel and bounded cost. Direct no tools. |
| G2 | PA-05/08/09 public/10 anonymous or mock/17 | Controlled public retrieval with citations, offline file task, immutable artifact, actual isolation. No personal OAuth or generic auth browser. |
| G3 | PA-12/13/19 + PA-07 exact internal publication | Scoped hybrid recall, quarantine/conflict/TTL/forget, reviewed immutable skill publication, rollback/revocation. No external Git action without ledger. |
| G4 | PA-06/07/09 optional/10/11/16 | Owner-scoped OAuth, exact typed write and approval, independent mock commit+timeout reconciliation, provider-specific contract and separately approved real smoke. Auth browser separate recipe proof; default disabled. |
| G5 | PA-14/15/16/18 | DST/overlap/duplicate triggers, bounded delegation, actual 14-day unattended read/draft observation with measured cost and no unauthorized effects observed. |
| G6 | PA-19/21/22/23 | Actual factory API/license/adapter verification, held-out paired improvement without safety regressions, approved publication/rollback, restore drill and operational report. |

## Gate report template

Gate / spec revision set / commit SHA / image digests / config & schema hash / OS, runtime & versions / policy, manifest, model, skill, fixture versions / environment / test ID and observations / negative controls / unresolved blockers / operator and owner approval / evidence timestamp / invalidation conditions.

Quality threshold provisional: predeclare target, >=20 held-out paired tasks and 3 replicates for nondeterministic candidate; improve task success >=5 pp OR cost/success >=10% reduction with non-decreasing success, no critical safety regression and non-target success drop <=5 pp. Report paired uncertainty; inconclusive blocked. Finite test pass not certification. Do not simulate elapsed 14-day observation or report mock integration as production proof.
