package contracts

import (
	"errors"
	"math/rand/v2"
	"reflect"
	"testing"
	"testing/quick"
)

var (
	srcA = MustParseUUID("00000001-0000-4000-8000-000000000001")
	srcB = MustParseUUID("00000002-0000-4000-8000-000000000002")
	srcC = MustParseUUID("00000003-0000-4000-8000-000000000003")
)

// allEnvelopes enumerates every valid (integrity, confidentiality,
// residency, tainted) combination; untrusted requires tainted.
func allEnvelopes() []LabelEnvelope {
	var out []LabelEnvelope
	sourceSets := [][]UUID{nil, {srcA}, {srcC, srcB}}
	n := 0
	for _, i := range AllIntegrity() {
		for _, c := range AllConfidentiality() {
			for _, r := range AllResidency() {
				for _, tainted := range []bool{false, true} {
					if i == IntegrityUntrusted && !tainted {
						continue
					}
					out = append(out, LabelEnvelope{Integrity: i, Confidentiality: c, Residency: r, Tainted: tainted, SourceIDs: sourceSets[n%3]})
					n++
				}
			}
		}
	}
	return out
}

func mustJoin(t *testing.T, in ...LabelEnvelope) LabelEnvelope {
	t.Helper()
	j, err := Join(in...)
	if err != nil {
		t.Fatalf("Join(%v): %v", in, err)
	}
	return j
}

func TestPA04_A01_JoinExhaustiveProperties(t *testing.T) {
	envs := allEnvelopes()
	if len(envs) != 4*4*2*2-4*2 {
		t.Fatalf("enumerated %d envelopes", len(envs))
	}
	for _, a := range envs {
		// Idempotent.
		if aa := mustJoin(t, a, a); !aa.Equal(mustJoin(t, a)) {
			t.Fatalf("not idempotent for %+v", a)
		}
		for _, b := range envs {
			ab, ba := mustJoin(t, a, b), mustJoin(t, b, a)
			if !ab.Equal(ba) {
				t.Fatalf("not commutative: %+v %+v", a, b)
			}
			if ab.Validate() != nil {
				t.Fatalf("join produced invalid envelope %+v", ab)
			}
			for _, in := range []LabelEnvelope{a, b} {
				// Restrictive / monotonic in every dimension.
				if ab.Confidentiality.Rank() < in.Confidentiality.Rank() {
					t.Fatalf("confidentiality lowered: %+v from %+v", ab, in)
				}
				if ab.Integrity.Trust() > in.Integrity.Trust() {
					t.Fatalf("integrity raised: %+v from %+v", ab, in)
				}
				if in.Residency == ResidencyLocalOnly && ab.Residency != ResidencyLocalOnly {
					t.Fatalf("local_only lost: %+v from %+v", ab, in)
				}
				if (in.Tainted || in.Integrity == IntegrityUntrusted) && !ab.Tainted {
					t.Fatalf("taint lost: %+v from %+v", ab, in)
				}
				for _, s := range in.SourceIDs {
					if !containsUUID(ab.SourceIDs, s) {
						t.Fatalf("source erased: %+v from %+v", ab, in)
					}
				}
			}
			// Exactness: join is the least restrictive upper bound.
			wantConf := a.Confidentiality
			if b.Confidentiality.Rank() > wantConf.Rank() {
				wantConf = b.Confidentiality
			}
			wantInt := a.Integrity
			if b.Integrity.Trust() < wantInt.Trust() {
				wantInt = b.Integrity
			}
			if ab.Confidentiality != wantConf || ab.Integrity != wantInt ||
				ab.Tainted != (a.Tainted || b.Tainted) {
				t.Fatalf("join not exact: %+v %+v -> %+v", a, b, ab)
			}
		}
	}
}

func containsUUID(s []UUID, u UUID) bool {
	for _, x := range s {
		if x == u {
			return true
		}
	}
	return false
}

func TestPA04_A01_JoinAssociative(t *testing.T) {
	envs := allEnvelopes()
	for _, a := range envs {
		for _, b := range envs {
			ab := mustJoin(t, a, b)
			for _, c := range envs {
				left := mustJoin(t, ab, c)
				right := mustJoin(t, a, mustJoin(t, b, c))
				flat := mustJoin(t, a, b, c)
				if !left.Equal(right) || !left.Equal(flat) {
					t.Fatalf("not associative: %+v %+v %+v", a, b, c)
				}
			}
		}
	}
}

func TestPA04_A01_JoinSourceUnionSortedDedup(t *testing.T) {
	a := LabelEnvelope{Integrity: IntegrityDerived, Confidentiality: ConfidentialityPublic, Residency: ResidencyHostedAllowed, SourceIDs: []UUID{srcC, srcA}}
	b := LabelEnvelope{Integrity: IntegrityDerived, Confidentiality: ConfidentialityPublic, Residency: ResidencyHostedAllowed, SourceIDs: []UUID{srcB, srcA}}
	j := mustJoin(t, a, b)
	if want := []UUID{srcA, srcB, srcC}; !reflect.DeepEqual(j.SourceIDs, want) {
		t.Fatalf("sources = %v, want %v", j.SourceIDs, want)
	}
}

// Randomised property over random source sets (testing/quick).
func TestPA04_A01_JoinQuick(t *testing.T) {
	envs := allEnvelopes()
	pool := []UUID{srcA, srcB, srcC, NewV4(), NewV7()}
	pick := func(r *rand.Rand) LabelEnvelope {
		e := envs[r.IntN(len(envs))]
		e.SourceIDs = nil
		for _, u := range pool {
			if r.IntN(2) == 0 {
				e.SourceIDs = append(e.SourceIDs, u)
			}
		}
		return e
	}
	f := func(seed1, seed2 uint64) bool {
		r := rand.New(rand.NewPCG(seed1, seed2))
		a, b, c := pick(r), pick(r), pick(r)
		x, err1 := Join(a, b, c)
		y, err2 := Join(c, mustJoin(t, b, a))
		return err1 == nil && err2 == nil && x.Equal(y) && len(x.SourceIDs) <= len(pool)
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 2000}); err != nil {
		t.Fatal(err)
	}
}

func TestPA01_A01_UnknownLabelDenied(t *testing.T) {
	good := LabelEnvelope{Integrity: IntegrityDerived, Confidentiality: ConfidentialityPersonal, Residency: ResidencyHostedAllowed}
	bad := []LabelEnvelope{
		{}, // missing everything
		{Integrity: "trusted", Confidentiality: ConfidentialityPersonal, Residency: ResidencyHostedAllowed},
		{Integrity: IntegrityDerived, Confidentiality: "secret", Residency: ResidencyHostedAllowed},
		{Integrity: IntegrityDerived, Confidentiality: ConfidentialityPersonal, Residency: "anywhere"},
		{Integrity: IntegrityDerived, Confidentiality: ConfidentialityPersonal},
		{Integrity: IntegrityUntrusted, Confidentiality: ConfidentialityPublic, Residency: ResidencyHostedAllowed, Tainted: false},
		{Integrity: IntegrityDerived, Confidentiality: ConfidentialityPublic, Residency: ResidencyHostedAllowed, SourceIDs: []UUID{{}}},
		{Integrity: IntegrityDerived, Confidentiality: ConfidentialityPublic, Residency: ResidencyHostedAllowed, SourceIDs: []UUID{srcA, srcA}},
	}
	for i, b := range bad {
		if b.Validate() == nil {
			t.Errorf("case %d: invalid label validated", i)
		}
		if _, err := Join(good, b); !errors.Is(err, ErrInvalidLabel) {
			t.Errorf("case %d: Join accepted invalid label: %v", i, err)
		}
	}
	if _, err := Join(); err == nil {
		t.Error("empty join accepted")
	}
}

func TestPA04_DeriveNeverGainsAuthority(t *testing.T) {
	for _, a := range allEnvelopes() {
		d, err := Derive(a)
		if err != nil {
			t.Fatal(err)
		}
		if d.Integrity.Trust() > IntegrityDerived.Trust() {
			t.Fatalf("derived output integrity %s from %s", d.Integrity, a.Integrity)
		}
		if d.Integrity.Trust() > a.Integrity.Trust() {
			t.Fatalf("derive raised integrity")
		}
		if d.Confidentiality != a.Confidentiality || d.Residency != a.Residency || d.Tainted != a.Tainted {
			t.Fatalf("derive changed other dimensions: %+v -> %+v", a, d)
		}
	}
	if DerivedAuthority() != AuthorityData {
		t.Fatal("derived authority must be data")
	}
}

func TestPA01_A01_EnumStrictText(t *testing.T) {
	type textEnum interface {
		UnmarshalText([]byte) error
	}
	cases := []struct {
		name  string
		fresh func() textEnum
		valid []string
	}{
		{"integrity", func() textEnum { return new(Integrity) }, []string{"system_controlled", "owner_confirmed", "derived", "untrusted"}},
		{"confidentiality", func() textEnum { return new(Confidentiality) }, []string{"public", "personal", "confidential", "restricted"}},
		{"residency", func() textEnum { return new(Residency) }, []string{"hosted_allowed", "local_only"}},
		{"authority", func() textEnum { return new(Authority) }, []string{"policy", "owner_instruction", "approved_skill", "data"}},
		{"effect", func() textEnum { return new(Effect) }, []string{"deny", "ask", "allow"}},
		{"role", func() textEnum { return new(Role) }, []string{"owner", "emergency_halt"}},
		{"channel", func() textEnum { return new(Channel) }, []string{"web", "linked_chat", "host_cli"}},
		{"auth_method", func() textEnum { return new(AuthMethod) }, []string{"passkey", "setup_token", "offline_recovery", "host_local", "linked_channel"}},
		{"error_code", func() textEnum { return new(ErrorCode) }, []string{"INVALID", "UNAUTHENTICATED", "FORBIDDEN", "NOT_FOUND", "CONFLICT", "EXPIRED", "HALTED", "BUDGET_EXCEEDED", "RETRYABLE", "UNAVAILABLE"}},
	}
	for _, c := range cases {
		for _, v := range c.valid {
			if err := c.fresh().UnmarshalText([]byte(v)); err != nil {
				t.Errorf("%s: valid %q rejected", c.name, v)
			}
		}
		for _, v := range []string{"", "unknown", "admin", " " + c.valid[0], c.valid[0] + "\x00", swapCase(c.valid[0])} {
			if err := c.fresh().UnmarshalText([]byte(v)); err == nil {
				t.Errorf("%s: invalid %q accepted", c.name, v)
			}
		}
	}
	if len(AllIntegrity()) != 4 || len(AllConfidentiality()) != 4 || len(AllResidency()) != 2 ||
		len(AllAuthority()) != 4 || len(AllEffects()) != 3 {
		t.Fatal("enum set size changed; update exhaustive tests")
	}
	if Integrity("x").Trust() != -1 || Confidentiality("x").Rank() != -1 {
		t.Fatal("unknown enum must have no rank")
	}
	if _, err := Integrity("bogus").MarshalText(); err == nil {
		t.Fatal("invalid enum marshalled")
	}
}

func swapCase(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - 32
		case c >= 'A' && c <= 'Z':
			b[i] = c + 32
		}
	}
	return string(b)
}
