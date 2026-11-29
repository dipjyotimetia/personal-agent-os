# ADR-012 — Strict JSON decoding for safety-sensitive wire types

- Status: Proposed
- Date: 2026-11-29
- Owner approval / evidence: pending; implementation and tests in W0-01b (`internal/contracts/decode.go`, `decode_test.go`)
- Related specifications and gates: [PA-01](../../specs/PA-01.md), [contracts](../architecture/contracts.md) ("Wire schemas versioned strict JSON ... reject unknown fields where safety-sensitive"), [ADR-011](011-toolchain-and-version-pins.md), [W0-01](../../planning/phase-0/W0-01.md), G0

## Context
Contracts require strict JSON for safety-sensitive wire types. Go's `encoding/json` (v1) with `DisallowUnknownFields` still accepts duplicate object members (last one wins) and matches member names case-insensitively, so `{"role":"owner"}` and `{"Role":"admin","role":"owner"}` can be read differently by two parsers. That ambiguity is exploitable for forged principals, labels and scopes. `encoding/json/v2` has the needed semantics natively but is not available at the module language version `go 1.26.0` pinned in `go.mod` (ADR-011 keeps go1.26 as the compatibility floor).

## Decision
`contracts.DecodeStrict(r io.Reader, v any) error` is the only sanctioned decoder for wire input of contract types. It:

- reads at most 1 MiB (`MaxStrictJSONBytes`) and rejects larger input;
- rejects invalid UTF-8, trailing data after the single top-level value, unknown fields and a non-pointer target;
- runs a reflection-guided pre-pass that rejects duplicate object members and any member name that is not an exact, case-sensitive match of a field's JSON name;
- rejects nesting deeper than 64;
- relies on `UnmarshalText` of enums, UUIDs and digests to reject unknown, empty and zero values, then calls `Validate()` when the target implements it;
- returns a `StrictDecodeError` with a fixed reason code (`read`, `too_large`, `syntax_or_schema`, `validation`) that never contains payload bytes or member names.

Adoption of `encoding/json/v2` is deferred until the language floor reaches go1.27 and the behaviour is shown equivalent by the existing `TestAUD01_T1_DecodeStrict*` tests.

## Alternatives
- `encoding/json` v1 plus `DisallowUnknownFields` only: leaves duplicate-key and case-insensitive ambiguity. Rejected.
- Third-party strict decoder: new supply-chain surface in a package that must stay standard-library only (import DAG test). Rejected.
- `encoding/json/v2` now: requires raising the go directive to 1.27. Deferred.

## Consequences
Slightly higher decode cost and a custom pre-pass to maintain. Types with custom `UnmarshalJSON` need explicit handling in the pre-pass. Error messages are deliberately uninformative to callers; diagnostics must come from tests, not payload echoes. A JSON `null` for a non-pointer field yields the zero value, so `Validate` must reject zero values for every required field.

## Validation
`go test -race ./internal/contracts` (`TestAUD01_T1_DecodeStrictAcceptsValid`, `TestAUD01_T1_DecodeStrictRejects`, `TestAUD01_T1_DecodeStrictErrorsLeakNoPayload`, `TestAUD01_T1_DecodeStrictTooLarge`, `TestPA01_A02_ForgedAdminPrincipalNotDecodable`). Evidence index: [evidence/W0-01](../../evidence/W0-01/README.md). Unresolved: fuzzing the pre-pass against the standard decoder is not yet implemented.

## Change impact
PA-01 (AUD-01-T1, PA-01-A02) and every later spec that defines a wire type. No schema or migration effect. Replacing this decision requires a superseding ADR and equal-or-stronger negative tests.
