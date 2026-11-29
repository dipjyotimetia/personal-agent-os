# Contributing

This is a documentation-first repository. Do not submit application features until assigned backlog item. License approval is pending; see [LICENSE-PENDING.md](LICENSE-PENDING.md). Until resolved, maintainers may review issues/documentation internally; do not accept external code contributions or claim an open-source grant.

Read [AGENTS.md](AGENTS.md), affected PA specs and [dependency plan](planning/dependencies.json). Propose changes with requirement and acceptance IDs, rationale, schema ownership, trust boundary, failure recovery and affected gates. Use ADR for architecture changes; do not silently replace security controls, add competing orchestration or broaden authority.

Run `python3 scripts/validate_docs.py`; for implementation use applicable unit/race/migration/integration/replay/real isolation/fault tests. Never put real credentials or personal records in issues, PRs, fixtures or logs. Use synthetic redacted evidence. Mandatory blocked/skipped test is not a pass. PRs should be small, focused and reviewable; update traceability, docs and rollback notes. No unverified benchmark or success claims. Security concerns follow [SECURITY.md](SECURITY.md), not public issue disclosure.
