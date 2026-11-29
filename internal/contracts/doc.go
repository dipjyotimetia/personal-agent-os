// Package contracts holds the canonical shared types and service ports of
// Personal Agent OS (PA-01 package ownership; docs/architecture/contracts.md).
//
// Rules enforced here (PA-01, AUD-01-T1):
//   - Every type has exactly one definition; other modules import these
//     instead of redefining them.
//   - Zero IDs and unknown/empty enum values are invalid. Optional IDs are
//     expressed only as explicit pointers.
//   - Wire decoding is strict (see DecodeStrict): unknown, duplicate or
//     case-variant members, trailing data and invalid values are rejected.
//   - Values in this package describe authority; they never create it.
//     Principal, Scope, Fence, labels and leases must come from trusted
//     middleware or the database, never from model, tool or user payloads.
//
// The package depends only on the Go standard library (enforced by
// internal/archtest).
package contracts
