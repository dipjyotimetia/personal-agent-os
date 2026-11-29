package audit

import (
	"errors"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

func chain(t *testing.T, n int) []Row {
	t.Helper()
	owner := contracts.NewV7()
	var rows []Row
	var prev *contracts.Digest
	for i := 1; i <= n; i++ {
		e := SafeEvent{OwnerID: owner, ActorRole: RoleBroker, Action: "action.claimed", TargetType: "action",
			TargetID: contracts.NewV7(), ReasonCode: "claimed", CorrelationID: contracts.NewV7(),
			Details: map[string]string{"from": "authorized"}}
		at := time.Unix(int64(1700000000+i), 0).UTC()
		h, err := Hash(e, int64(i), prev, at)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, Row{SafeEvent: e, Seq: int64(i), PrevHash: prev, RowHash: h, At: at})
		d := h
		prev = &d
	}
	return rows
}

// TestPA18_AuditChainTamperDetected (supporting PA-18-A06; full anchor and
// concurrency acceptance is W0-05c): any change to a row, reordering or
// deletion breaks verification at the first affected sequence.
func TestPA18_AuditChainTamperDetected(t *testing.T) {
	rows := chain(t, 5)
	if seq, err := Verify(rows); err != nil {
		t.Fatalf("clean chain: seq %d %v", seq, err)
	}
	tamper := map[string]func([]Row) []Row{
		"reason":  func(r []Row) []Row { r[2].ReasonCode = "other"; return r },
		"target":  func(r []Row) []Row { r[1].TargetID = contracts.NewV7(); return r },
		"details": func(r []Row) []Row { r[3].Details = map[string]string{"from": "unknown"}; return r },
		"time":    func(r []Row) []Row { r[0].At = r[0].At.Add(time.Second); return r },
		"delete":  func(r []Row) []Row { return append(r[:2:2], r[3:]...) },
		"swap":    func(r []Row) []Row { r[1], r[2] = r[2], r[1]; return r },
	}
	for name, f := range tamper {
		rs := f(append([]Row(nil), chain(t, 5)...))
		if _, err := Verify(rs); !errors.Is(err, ErrChainBroken) {
			t.Errorf("%s: tamper not detected", name)
		}
	}
}

// TestPA18_AuditSafeMetadataOnly: free text, payload-like details and
// unknown actor roles are rejected before anything is written.
func TestPA18_AuditSafeMetadataOnly(t *testing.T) {
	ok := SafeEvent{OwnerID: contracts.NewV7(), ActorRole: RoleAPI, Action: "action.authorized", TargetType: "action",
		TargetID: contracts.NewV7(), ReasonCode: "owner_approved", CorrelationID: contracts.NewV7()}
	if ok.Validate() != nil {
		t.Fatal("valid event rejected")
	}
	for name, mut := range map[string]func(*SafeEvent){
		"free text reason": func(e *SafeEvent) { e.ReasonCode = "Owner said: send it" },
		"payload detail":   func(e *SafeEvent) { e.Details = map[string]string{"note": "SYNTHETIC body text"} },
		"role":             func(e *SafeEvent) { e.ActorRole = "model" },
		"zero target":      func(e *SafeEvent) { e.TargetID = contracts.UUID{} },
	} {
		e := ok
		mut(&e)
		if e.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
