package approvals

import (
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// TestPA07_RequestExpiryComparedAtStoredPrecision is a regression test for a
// CI-only failure: Linux clocks carry nanoseconds, the action row's
// expires_at is truncated to microseconds by timestamptz, and an untruncated
// request expiry compared as "later" than the stored one. macOS clocks only
// tick in microseconds, so this used to pass locally and fail on Linux.
func TestPA07_RequestExpiryComparedAtStoredPrecision(t *testing.T) {
	var d contracts.Digest
	d[0] = 1
	base := time.Date(2026, 11, 29, 12, 0, 0, 123456789, time.UTC) // nanosecond component
	row := actionledger.Row{ID: contracts.NewV7(), Digest: d, PolicyRevision: 3,
		ExpiresAt: base.Truncate(time.Microsecond)} // as read back from Postgres
	req := ApprovalRequest{ActionID: row.ID, Digest: d, PolicyRevision: 3, Severity: "standard"}

	for _, tc := range []struct {
		name string
		exp  time.Time
		ok   bool
	}{
		{"same instant with extra nanoseconds", base, true},
		{"exactly stored value", base.Truncate(time.Microsecond), true},
		{"earlier", base.Add(-time.Second), true},
		{"one microsecond later rejected", base.Truncate(time.Microsecond).Add(time.Microsecond), false},
		{"one second later rejected", base.Add(time.Second), false},
	} {
		r := req
		r.ExpiresAt = tc.exp
		if got := validRequest(row, r); got != tc.ok {
			t.Errorf("%s: validRequest = %v, want %v", tc.name, got, tc.ok)
		}
	}

	// Mismatched identity fields are still rejected.
	bad := req
	bad.ExpiresAt = base
	bad.PolicyRevision = 4
	if validRequest(row, bad) {
		t.Error("policy revision mismatch accepted")
	}
	bad = req
	bad.ExpiresAt = base
	bad.Severity = "low"
	if validRequest(row, bad) {
		t.Error("unknown severity accepted")
	}
}
