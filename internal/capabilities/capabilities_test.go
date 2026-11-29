package capabilities

import (
	"errors"
	"strings"
	"testing"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

func appendDef(t *testing.T) Definition {
	t.Helper()
	d, ok := MockCatalog()[OpMockNotesAppend]
	if !ok {
		t.Fatal("mock catalog lacks append")
	}
	return d
}

// TestPA05_A07_ArgsStrictAndBounded: the reviewed schema accepts exactly
// the declared fields and rejects unknown, duplicate, case-variant,
// wrongly typed, float, oversized and missing-required arguments with a
// safe reason that never echoes the payload.
func TestPA05_A07_ArgsStrictAndBounded(t *testing.T) {
	s := appendDef(t).Input
	got, err := s.Parse([]byte(`{"note":"synthetic note","priority":3}`))
	if err != nil {
		t.Fatalf("valid args rejected: %v", err)
	}
	if got["note"] != "synthetic note" || got["priority"] != int64(3) {
		t.Fatalf("parsed = %#v", got)
	}
	canary := "SYNTHETIC-ARG-CANARY-9d2e"
	for name, raw := range map[string]string{
		"unknown field":   `{"note":"x","url":"` + canary + `"}`,
		"duplicate":       `{"note":"x","note":"` + canary + `"}`,
		"case variant":    `{"Note":"` + canary + `"}`,
		"missing":         `{"tag":"` + canary + `"}`,
		"wrong type":      `{"note":1}`,
		"float":           `{"note":"x","priority":1.0}`,
		"exponent":        `{"note":"x","priority":1e0}`,
		"leading zero":    `{"note":"x","priority":03}`,
		"out of range":    `{"note":"x","priority":6}`,
		"negative zero":   `{"note":"x","priority":-0}`,
		"too long":        `{"note":"` + strings.Repeat("a", 281) + `"}`,
		"oversized":       `{"note":"` + strings.Repeat("a", 3000) + `"}`,
		"array":           `["note"]`,
		"trailing":        `{"note":"x"} {}`,
		"null":            `null`,
		"bad utf8":        "{\"note\":\"\xff\"}",
		"nested object":   `{"note":{"x":1}}`,
		"boolean as text": `{"note":"x","priority":"true"}`,
	} {
		_, err := s.Parse([]byte(raw))
		var ae *ErrArgs
		if !errors.As(err, &ae) {
			t.Errorf("%s: err = %v, want *ErrArgs", name, err)
			continue
		}
		if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), "note") {
			t.Errorf("%s: error echoes payload: %v", name, err)
		}
	}
}

// TestPA05_A02_LocalSideEffectNotDowngradable: an external_write capability
// can never be defined without an approval floor (whatever a remote
// annotation claims), destructive/credential/config need WebAuthn UV, and
// safe_read retry is impossible for mutations.
func TestPA05_A02_LocalSideEffectNotDowngradable(t *testing.T) {
	d := appendDef(t)
	if err := d.Validate(); err != nil {
		t.Fatalf("mock append invalid: %v", err)
	}
	cases := map[string]func(*Definition){
		"write without floor":       func(d *Definition) { d.ApprovalFloor = FloorNone },
		"destructive exact only":    func(d *Definition) { d.SideEffect = EffectDestructive },
		"credential exact only":     func(d *Definition) { d.SideEffect = EffectCredential },
		"retry on write":            func(d *Definition) { d.RetryClass = RetrySafeRead },
		"provider idempotent retry": func(d *Definition) { d.RetryClass = "provider_idempotent" },
		"unknown effect":            func(d *Definition) { d.SideEffect = "click" },
		"target op mismatch":        func(d *Definition) { d.Targets[0].Operation = "mock.other" },
		"http target":               func(d *Definition) { d.Targets[0].Origin = "http://effects.mock.example" },
		"ip target":                 func(d *Definition) { d.Targets[0].Origin = "https://127.0.0.1" },
		"no targets":                func(d *Definition) { d.Targets = nil },
		"limit above schema":        func(d *Definition) { d.Limits.MaxInputBytes = d.Input.MaxBytes + 1 },
	}
	for name, mut := range cases {
		c := appendDef(t)
		c.Targets = append([]contracts.Target(nil), c.Targets...)
		mut(&c)
		if c.Validate() == nil {
			t.Errorf("%s: unsafe definition accepted", name)
		}
	}
	for op, def := range MockCatalog() {
		if err := def.Validate(); err != nil {
			t.Errorf("mock %s invalid: %v", op, err)
		}
	}
}

func manifestFor(t *testing.T, d Definition) Manifest {
	t.Helper()
	sd, err := SchemaDigest(d.Input, d.Result)
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{ID: contracts.NewV7(), OwnerID: contracts.NewV7(), Version: 1, Operation: d.Operation,
		InputSchemaRef: contracts.NewV7(), ResultSchemaRef: contracts.NewV7(), SchemaDigest: sd,
		SideEffect: d.SideEffect, RetryClass: d.RetryClass, ApprovalFloor: d.ApprovalFloor, Targets: d.Targets,
		Limits: d.Limits, AdapterVersion: d.AdapterVersion, Enabled: true}
	m.ManifestDigest, err = m.ComputeDigest()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestPA05_A01_ManifestDriftDetected: every reviewed manifest field is
// covered by the manifest digest, and the registered row must equal the
// locally reviewed definition.
func TestPA05_A01_ManifestDriftDetected(t *testing.T) {
	d := appendDef(t)
	m := manifestFor(t, d)
	if !m.matchesDefinition(d) {
		t.Fatal("fresh manifest does not match its definition")
	}
	base := m.ManifestDigest
	acct := contracts.NewV7()
	muts := map[string]func(*Manifest){
		"version":   func(m *Manifest) { m.Version = 2 },
		"operation": func(m *Manifest) { m.Operation = "mock.notes.delete" },
		"schema":    func(m *Manifest) { m.SchemaDigest = contracts.SHA256([]byte("other")) },
		"account":   func(m *Manifest) { m.AccountID = &acct },
		"effect":    func(m *Manifest) { m.SideEffect = EffectRead },
		"floor":     func(m *Manifest) { m.ApprovalFloor = FloorNone },
		"target": func(m *Manifest) {
			m.Targets = []contracts.Target{{Origin: MockTargetOrigin, Path: "/v1/notes2", Method: "POST", Operation: OpMockNotesAppend}}
		},
		"limits":  func(m *Manifest) { m.Limits.MaxInputBytes = 100 },
		"adapter": func(m *Manifest) { m.AdapterVersion = "effecttest.v2" },
		"in ref":  func(m *Manifest) { m.InputSchemaRef = contracts.NewV7() },
	}
	for name, mut := range muts {
		c := m
		c.Targets = append([]contracts.Target(nil), m.Targets...)
		mut(&c)
		got, err := c.ComputeDigest()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got == base {
			t.Errorf("%s: digest unchanged", name)
		}
	}
	// Code-side drift: a changed definition no longer matches the row.
	d2 := appendDef(t)
	d2.Input.Fields = append([]Field(nil), d2.Input.Fields...)
	d2.Input.Fields[0].MaxLen = 10000
	d2.Input.MaxBytes = 20000
	if m.matchesDefinition(d2) {
		t.Fatal("schema drift not detected")
	}
	if m.HasTarget(contracts.Target{Origin: MockTargetOrigin, Path: "/v1/notes", Method: "PUT", Operation: OpMockNotesAppend}) {
		t.Fatal("target matching is not exact")
	}
}
