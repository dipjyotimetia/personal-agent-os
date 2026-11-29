package contracts

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestAUD01_T1_UUIDGenerated(t *testing.T) {
	seen := map[UUID]bool{}
	for i := 0; i < 1000; i++ {
		for _, u := range []UUID{NewV4(), NewV7()} {
			if err := u.Validate(); err != nil {
				t.Fatalf("generated uuid %s invalid: %v", u, err)
			}
			if seen[u] {
				t.Fatalf("duplicate uuid %s", u)
			}
			seen[u] = true
			p, err := ParseUUID(u.String())
			if err != nil || p != u {
				t.Fatalf("round trip %s: %v", u, err)
			}
		}
	}
	if NewV4().Version() != 4 || NewV7().Version() != 7 {
		t.Fatal("wrong versions")
	}
}

func TestUUIDV7Timestamp(t *testing.T) {
	at := time.UnixMilli(1_790_000_000_123)
	u := newV7At(at)
	var ms int64
	for i := 0; i < 6; i++ {
		ms = ms<<8 | int64(u[i])
	}
	if ms != at.UnixMilli() {
		t.Fatalf("v7 timestamp = %d, want %d", ms, at.UnixMilli())
	}
	if newV7At(at.Add(time.Millisecond)).Compare(u) <= 0 {
		t.Fatal("v7 not ordered across milliseconds")
	}
}

func TestAUD01_T1_UUIDStrictParse(t *testing.T) {
	valid := "0190f1c2-7a3b-7c4d-8e5f-0123456789ab"
	if _, err := ParseUUID(valid); err != nil {
		t.Fatalf("valid v7 rejected: %v", err)
	}
	bad := []string{
		"",
		"00000000-0000-0000-0000-000000000000", // zero
		"ffffffff-ffff-ffff-ffff-ffffffffffff", // max / bad variant
		strings.ToUpper(valid),                 // upper case
		"{" + valid + "}",
		"urn:uuid:" + valid,
		strings.ReplaceAll(valid, "-", ""),
		" " + valid,
		valid + " ",
		"0190f1c2-7a3b-1c4d-8e5f-0123456789ab", // version 1
		"0190f1c2-7a3b-7c4d-ce5f-0123456789ab", // non-RFC variant
		"0190f1c2-7a3b-7c4d-8e5f-0123456789ag", // non-hex
		"0190f1c27-a3b-7c4d-8e5f-0123456789ab", // hyphen misplaced
	}
	for _, s := range bad {
		if _, err := ParseUUID(s); err == nil {
			t.Errorf("ParseUUID(%q) accepted", s)
		}
	}
}

func TestAUD01_T1_ZeroUUIDRejected(t *testing.T) {
	var z UUID
	if z.Validate() == nil {
		t.Fatal("zero uuid valid")
	}
	if _, err := z.MarshalText(); err == nil {
		t.Fatal("zero uuid marshalled")
	}
	var u UUID
	if err := u.UnmarshalText([]byte("00000000-0000-0000-0000-000000000000")); err == nil {
		t.Fatal("zero uuid unmarshalled")
	}
}

// FuzzParseUUID: any accepted string is canonical (re-encodes identically),
// valid and non-zero; no input panics.
func FuzzParseUUID(f *testing.F) {
	f.Add("0190f1c2-7a3b-7c4d-8e5f-0123456789ab")
	f.Add("00000000-0000-0000-0000-000000000000")
	f.Add("0190F1C2-7A3B-7C4D-8E5F-0123456789AB")
	f.Add("0000000a-0000-4000-8000-00000000000a")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseUUID(s)
		if err != nil {
			if u != (UUID{}) {
				t.Fatal("non-zero value returned with error")
			}
			return
		}
		if u.IsZero() || u.Validate() != nil {
			t.Fatalf("accepted invalid uuid %q", s)
		}
		if u.String() != s {
			t.Fatalf("accepted non-canonical %q (canonical %q)", s, u.String())
		}
		b, err := u.MarshalText()
		if err != nil || !bytes.Equal(b, []byte(s)) {
			t.Fatalf("marshal mismatch for %q", s)
		}
	})
}

func TestDigestText(t *testing.T) {
	d := SHA256([]byte("synthetic"))
	b, err := d.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	var e Digest
	if err := e.UnmarshalText(b); err != nil || e != d {
		t.Fatalf("round trip: %v", err)
	}
	for _, s := range []string{"", strings.Repeat("0", 64), strings.ToUpper(string(b)), string(b[:63]), string(b) + "0"} {
		if err := e.UnmarshalText([]byte(s)); err == nil {
			t.Errorf("digest %q accepted", s)
		}
	}
	if _, err := (Digest{}).MarshalText(); err == nil {
		t.Error("zero digest marshalled")
	}
}
