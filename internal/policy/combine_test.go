package policy_test

import (
	"slices"
	"testing"
	"testing/quick"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/policy"
)

var effectsUnderTest = append(contracts.AllEffects(), "", "maybe")

func rank(e contracts.Effect) int {
	switch e {
	case contracts.EffectAllow:
		return 2
	case contracts.EffectAsk:
		return 1
	}
	return 0 // deny and unknown
}

// TestPA01_A01_DenyDominanceExhaustive checks every sequence up to length 4
// over all effects plus unknown values: result is the minimum (deny > ask >
// allow), unknown counts as deny, and the result is order-independent.
func TestPA01_A01_DenyDominanceExhaustive(t *testing.T) {
	if policy.CombineEffects() != contracts.EffectDeny {
		t.Fatal("empty must deny")
	}
	var walk func(seq []contracts.Effect)
	walk = func(seq []contracts.Effect) {
		if len(seq) > 0 {
			got := policy.CombineEffects(seq...)
			want := contracts.EffectAllow
			for _, e := range seq {
				switch rank(e) {
				case 0:
					want = contracts.EffectDeny
				case 1:
					if want != contracts.EffectDeny {
						want = contracts.EffectAsk
					}
				}
			}
			if got != want {
				t.Fatalf("CombineEffects(%v) = %s, want %s", seq, got, want)
			}
			rev := slices.Clone(seq)
			slices.Reverse(rev)
			if policy.CombineEffects(rev...) != got {
				t.Fatalf("order dependent: %v", seq)
			}
		}
		if len(seq) == 4 {
			return
		}
		for _, e := range effectsUnderTest {
			walk(append(slices.Clone(seq), e))
		}
	}
	walk(nil)
}

func TestPA01_A01_DenyDominanceQuick(t *testing.T) {
	all := contracts.AllEffects()
	f := func(idx []uint8) bool {
		seq := make([]contracts.Effect, 0, len(idx)+1)
		for _, i := range idx {
			seq = append(seq, all[int(i)%len(all)])
		}
		seq = append(seq, contracts.EffectDeny)
		return policy.CombineEffects(seq...) == contracts.EffectDeny
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}
