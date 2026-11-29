# Synthetic test fixtures

All data used by tests, fixtures and committed evidence is **synthetic**. Nothing here may contain real personal content, real credentials, real tokens, real provider responses or real contact details.

## Two synthetic owners

Defined once in [`internal/policy/policytest/fakes.go`](../../internal/policy/policytest/fakes.go) (`policytest.OwnerA`, `policytest.OwnerB`; `policytest.SyntheticAuth` builds a valid owner `AuthContext` for either). They are fixed RFC 9562 v4 UUIDs:

| Owner | UUID |
|---|---|
| `OwnerA` | `0000000a-0000-4000-8000-00000000000a` |
| `OwnerB` | `0000000b-0000-4000-8000-00000000000b` |

Every owner-scoped test uses both owners so cross-owner access, FK and reference-resolution failures are exercised (contracts.md "test two synthetic owners"). The integration tests (`test/integration`) create their own random-UUID owners per database; they follow the same two-owner rule. Do not add a third fixture identity without updating this file.

## Rules

1. Synthetic only. No real names, e-mail addresses, phone numbers, files, memory content, URLs of personal accounts or employer data.
2. E-mail addresses use `example.com` or `example.org` (RFC 2606) only.
3. No secrets, even "expired" or "test" ones: no private keys, `sk-` style keys, cloud access keys, OAuth/JWT tokens, DSNs containing a password. Test databases get random per-run passwords generated in memory by the harness.
4. Canary values for leak tests must be generated at run time or clearly artificial; never derived from a real secret.
5. Text only. Binary blobs cannot be reviewed and are rejected by the scanner.
6. Real provider calls, real connectors and real notification sends are prohibited in CI.

## Enforcement and negative control

`go test ./internal/archtest` runs:

- `TestAUD01_T1_SyntheticFixturesOnly`: scans `test/` and `evidence/` for private-key blocks, `sk-` keys, AWS key IDs, GitHub/Slack tokens, JWTs, DSNs with inline passwords, binary files and e-mail addresses outside `example.com`/`example.org`. Findings print file, line and rule name only, never the value.
- `TestAUD01_T1_FixtureScanNegativeControl`: plants one canary per rule (assembled at run time) in a temporary directory and fails unless every rule fires, and also asserts that permitted synthetic forms are not flagged. A scanner that matches nothing therefore fails the suite.

See [test conventions](../../docs/testing/conventions.md).
