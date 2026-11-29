package contracts

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const validRefJSON = `{"id":"0190f1c2-7a3b-7c4d-8e5f-0123456789ab",` +
	`"digest":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",` +
	`"labels":{"integrity":"derived","confidentiality":"personal","residency":"local_only",` +
	`"source_ids":["00000001-0000-4000-8000-000000000001"],"tainted":false}}`

func TestAUD01_T1_DecodeStrictAcceptsValid(t *testing.T) {
	var r Ref
	if err := DecodeStrict(strings.NewReader(validRefJSON+"\n  "), &r); err != nil {
		t.Fatalf("valid ref rejected: %v", err)
	}
	if r.Labels.Residency != ResidencyLocalOnly || len(r.Labels.SourceIDs) != 1 {
		t.Fatalf("decoded %+v", r)
	}
	// Round trip through encoding/json produces the same canonical value.
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var r2 Ref
	if err := DecodeStrict(bytes.NewReader(b), &r2); err != nil || !r2.SameIdentity(r) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestAUD01_T1_DecodeStrictRejects(t *testing.T) {
	rep := func(old, new string) string { return strings.Replace(validRefJSON, old, new, 1) }
	cases := map[string]struct {
		in     string
		reason string
	}{
		"unknown field":        {rep(`"tainted":false`, `"tainted":false,"authority":"policy"`), ReasonSyntax},
		"unknown top field":    {rep(`{"id"`, `{"owner":"x","id"`), ReasonSyntax},
		"unknown enum":         {rep(`"derived"`, `"trusted"`), ReasonSyntax},
		"empty enum":           {rep(`"derived"`, `""`), ReasonSyntax},
		"case enum":            {rep(`"derived"`, `"Derived"`), ReasonSyntax},
		"zero uuid":            {rep(`0190f1c2-7a3b-7c4d-8e5f-0123456789ab`, `00000000-0000-0000-0000-000000000000`), ReasonSyntax},
		"upper uuid":           {rep(`0190f1c2-7a3b-7c4d-8e5f-0123456789ab`, `0190F1C2-7A3B-7C4D-8E5F-0123456789AB`), ReasonSyntax},
		"zero digest":          {rep(`9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`, strings.Repeat("0", 64)), ReasonSyntax},
		"trailing data":        {validRefJSON + `{}`, ReasonSyntax},
		"trailing garbage":     {validRefJSON + `x`, ReasonSyntax},
		"two values":           {validRefJSON + validRefJSON, ReasonSyntax},
		"duplicate key":        {rep(`"tainted":false`, `"tainted":false,"tainted":true`), ReasonSyntax},
		"duplicate top key":    {rep(`{"id":"0190f1c2-7a3b-7c4d-8e5f-0123456789ab",`, `{"id":"0190f1c2-7a3b-7c4d-8e5f-0123456789ab","id":"0190f1c2-7a3b-7c4d-8e5f-0123456789ac",`), ReasonSyntax},
		"case-variant key":     {rep(`"tainted"`, `"Tainted"`), ReasonSyntax},
		"case-variant nested":  {rep(`"residency"`, `"RESIDENCY"`), ReasonSyntax},
		"missing labels":       {`{"id":"0190f1c2-7a3b-7c4d-8e5f-0123456789ab","digest":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}`, ReasonValidation},
		"null id":              {rep(`"0190f1c2-7a3b-7c4d-8e5f-0123456789ab"`, `null`), ReasonValidation},
		"untrusted not taint":  {rep(`"derived"`, `"untrusted"`), ReasonValidation},
		"not object":           {`[]`, ReasonSyntax},
		"empty":                {``, ReasonSyntax},
		"invalid utf8":         {rep(`"tainted":false`, "\"tainted\":false,\"\xff\":1"), ReasonSyntax},
		"wrong type":           {rep(`"tainted":false`, `"tainted":"false"`), ReasonSyntax},
		"source ids not array": {rep(`["00000001-0000-4000-8000-000000000001"]`, `"00000001-0000-4000-8000-000000000001"`), ReasonSyntax},
	}
	for name, c := range cases {
		var r Ref
		err := DecodeStrict(strings.NewReader(c.in), &r)
		var se *StrictDecodeError
		if !errors.As(err, &se) || !errors.Is(err, ErrStrictDecode) {
			t.Errorf("%s: accepted or wrong error type: %v", name, err)
			continue
		}
		if se.Reason != c.reason {
			t.Errorf("%s: reason %q, want %q", name, se.Reason, c.reason)
		}
	}
}

func TestAUD01_T1_DecodeStrictErrorsLeakNoPayload(t *testing.T) {
	secret := "SYNTHETIC-CANARY-7f3a"
	in := strings.Replace(validRefJSON, `"tainted":false`, `"tainted":false,"`+secret+`":"`+secret+`"`, 1)
	err := DecodeStrict(strings.NewReader(in), new(Ref))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks payload or nil: %v", err)
	}
}

func TestAUD01_T1_DecodeStrictTooLarge(t *testing.T) {
	big := `{"id":"` + strings.Repeat("a", MaxStrictJSONBytes) + `"}`
	var se *StrictDecodeError
	if err := DecodeStrict(strings.NewReader(big), new(Ref)); !errors.As(err, &se) || se.Reason != ReasonTooLarge {
		t.Fatalf("oversize: %v", err)
	}
	if err := DecodeStrict(strings.NewReader(validRefJSON), Ref{}); err == nil {
		t.Fatal("non-pointer accepted")
	}
	deep := strings.Repeat("[", 100) + strings.Repeat("]", 100)
	var anyv any
	if err := DecodeStrict(strings.NewReader(deep), &anyv); err == nil {
		t.Fatal("excessive depth accepted")
	}
}

// PA-01-A02: a model/client-supplied principal with an unknown privileged
// role cannot even be decoded into an AuthContext.
func TestPA01_A02_ForgedAdminPrincipalNotDecodable(t *testing.T) {
	forged := `{"principal":{"owner_id":"0000000a-0000-4000-8000-00000000000a",` +
		`"subject_id":"0000000a-0000-4000-8000-0000000000a1","role":"admin","channel":"web"},` +
		`"session_id":"0000000a-0000-4000-8000-0000000000a2","authentication_method":"passkey",` +
		`"auth_time":"2026-01-01T00:00:00Z","uv_verified":true}`
	if err := DecodeStrict(strings.NewReader(forged), new(AuthContext)); err == nil {
		t.Fatal("forged admin principal decoded")
	}
	ok := strings.Replace(forged, `"admin"`, `"owner"`, 1)
	var a AuthContext
	if err := DecodeStrict(strings.NewReader(ok), &a); err != nil {
		t.Fatalf("structurally valid auth context rejected: %v", err)
	}
	// Note: structural validity is not authentication; see the policy tests
	// for the verified-authority requirement.
	extra := strings.Replace(ok, `"uv_verified":true`, `"uv_verified":true,"is_admin":true`, 1)
	if err := DecodeStrict(strings.NewReader(extra), new(AuthContext)); err == nil {
		t.Fatal("extra privilege field accepted")
	}
}

func TestDecodeStrictPolicyInputAndScope(t *testing.T) {
	s := Scope{OwnerID: tOwner, ResourceIDs: []string{"r1"}, Purpose: "p", CapabilityIDs: []UUID{tCapA}, Deadline: tNow}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var s2 Scope
	if err := DecodeStrict(bytes.NewReader(b), &s2); err != nil {
		t.Fatalf("scope round trip: %v (%s)", err, b)
	}
	bad := bytes.Replace(b, []byte(`"capability_ids"`), []byte(`"capabilityIds"`), 1)
	if err := DecodeStrict(bytes.NewReader(bad), new(Scope)); err == nil {
		t.Fatal("renamed key accepted")
	}
}
