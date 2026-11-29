package broker

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// TestPA05_CredentialNeverFormatted: the broker-only credential value is
// never revealed by formatting (logs, errors, %v of structs holding it).
func TestPA05_CredentialNeverFormatted(t *testing.T) {
	const secret = "SYNTHETIC-MOCK-CREDENTIAL-55aa"
	c := NewCredential(secret)
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%v %+v %s", c, c, c), fmt.Sprintf("%v", struct{ C Credential }{c})} {
		if strings.Contains(s, secret) {
			t.Fatalf("credential leaked by formatting: %q", s)
		}
	}
	if c.Value() != secret {
		t.Fatal("transport value lost")
	}
}

// TestPA05_StepMarkerDeterministic: the per-step idempotency marker is a
// valid, deterministic, step-unique identifier.
func TestPA05_StepMarkerDeterministic(t *testing.T) {
	run := contracts.NewV7()
	a := stepMarkerID(contracts.StepKey{RunID: run, StepNo: 1})
	if a.Validate() != nil || a != stepMarkerID(contracts.StepKey{RunID: run, StepNo: 1}) {
		t.Fatal("marker invalid or not deterministic")
	}
	if a == stepMarkerID(contracts.StepKey{RunID: run, StepNo: 2}) ||
		a == stepMarkerID(contracts.StepKey{RunID: contracts.NewV7(), StepNo: 1}) {
		t.Fatal("marker collides across steps/runs")
	}
}
