// Package runtimetest holds synthetic test fakes for the PA-02 runtime
// ports: a mock model gateway with an independent call recorder, a
// deterministic context source, an in-memory action/approval port and a
// workflow-history content scanner. It is a test-fake package: production
// packages must never import it (enforced by internal/archtest). No fake
// performs network I/O or uses real credentials; all content is synthetic.
package runtimetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/runtime"
)

// Canary is embedded in synthetic prompts and responses. Workflow history
// must never contain it (PA-02-A06). It is synthetic and secret-like on
// purpose, but does not match any fixture scanner rule.
const Canary = "SYNTHETIC-CANARY-PROMPT-7f3a9c"

// ResponseCanary is embedded in synthetic model responses.
const ResponseCanary = "SYNTHETIC-CANARY-RESPONSE-41be02"

// MockModel is the synthetic model gateway. It records every call keyed by
// ModelCallKey independently of anything the workflow or DB claims
// (PA-19-A02 style effect recorder).
type MockModel struct {
	mu    sync.Mutex
	calls []runtime.ModelCallKey
	// Hook, if set, runs inside Complete before the response is returned
	// (fault injection: block, fail or observe).
	Hook func(ctx context.Context, key runtime.ModelCallKey) error
}

// Complete records the call and returns synthetic content.
func (m *MockModel) Complete(ctx context.Context, req runtime.ModelRequest) (runtime.ModelResponse, error) {
	m.mu.Lock()
	m.calls = append(m.calls, req.Key)
	hook := m.Hook
	m.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, req.Key); err != nil {
			return runtime.ModelResponse{}, err
		}
	}
	body := fmt.Sprintf(`{"synthetic":true,"run":%q,"step":%d,"text":%q,"prompt_digest":%q}`,
		req.Key.RunID.String(), req.Key.StepNo, ResponseCanary, contracts.SHA256(req.Prompt).String())
	return runtime.ModelResponse{Content: []byte(body)}, nil
}

// Calls returns a copy of the recorded calls.
func (m *MockModel) Calls() []runtime.ModelCallKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]runtime.ModelCallKey(nil), m.calls...)
}

// CallsFor counts calls for one step.
func (m *MockModel) CallsFor(key contracts.StepKey) int {
	n := 0
	for _, c := range m.Calls() {
		if c.RunID == key.RunID && c.StepNo == key.StepNo {
			n++
		}
	}
	return n
}

// Context is a deterministic synthetic context source: the same (owner,
// step) always yields the same bytes, which contain Canary.
type Context struct{}

// Assemble returns synthetic context bytes.
func (Context) Assemble(_ context.Context, owner contracts.UUID, key contracts.StepKey) ([]byte, error) {
	return []byte(fmt.Sprintf(`{"synthetic":true,"owner":%q,"run":%q,"step":%d,"instruction":%q}`,
		owner.String(), key.RunID.String(), key.StepNo, Canary)), nil
}

// Actions is an in-memory stand-in for the PA-06/PA-07 ledger. Proposals
// maps step number to proposal count; IDs are stable per (run, step,
// ordinal). Decisions default to EffectAsk (pending).
type Actions struct {
	mu        sync.Mutex
	Proposals map[int32]int
	ids       map[contracts.StepKey][]contracts.UUID
	decisions map[contracts.UUID]contracts.Effect
	persist   int
}

// PersistProposals returns the stable action IDs of a step.
func (a *Actions) PersistProposals(_ context.Context, key contracts.StepKey, responseRef contracts.UUID) ([]contracts.UUID, error) {
	if responseRef.Validate() != nil {
		return nil, errors.New("runtimetest: invalid response ref")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.persist++
	if a.ids == nil {
		a.ids = map[contracts.StepKey][]contracts.UUID{}
	}
	if ids, ok := a.ids[key]; ok {
		return append([]contracts.UUID(nil), ids...), nil
	}
	var ids []contracts.UUID
	for i := 0; i < a.Proposals[key.StepNo]; i++ {
		ids = append(ids, contracts.NewV7())
	}
	a.ids[key] = ids
	return append([]contracts.UUID(nil), ids...), nil
}

// ActionIDs returns the action IDs assigned to a step (nil if none yet).
func (a *Actions) ActionIDs(key contracts.StepKey) []contracts.UUID {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]contracts.UUID(nil), a.ids[key]...)
}

// Decide records an authoritative decision (allow or deny).
func (a *Actions) Decide(id contracts.UUID, e contracts.Effect) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.decisions == nil {
		a.decisions = map[contracts.UUID]contracts.Effect{}
	}
	a.decisions[id] = e
}

// Decision returns the recorded decision or EffectAsk (pending).
func (a *Actions) Decision(_ context.Context, id contracts.UUID) (contracts.Decision, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.decisions[id]; ok {
		return contracts.Decision{Effect: e, ReasonCode: "synthetic", Revision: 1}, nil
	}
	return contracts.Decision{Effect: contracts.EffectAsk, ReasonCode: "pending", Revision: 1}, nil
}

// ScanForCanaries reports which forbidden synthetic content markers occur
// in data (for example a JSON-encoded workflow history). It returns marker
// names only, never surrounding bytes.
func ScanForCanaries(data []byte) []string {
	var found []string
	for name, c := range map[string]string{"prompt": Canary, "response": ResponseCanary} {
		if bytes.Contains(data, []byte(c)) {
			found = append(found, name)
		}
	}
	return found
}
