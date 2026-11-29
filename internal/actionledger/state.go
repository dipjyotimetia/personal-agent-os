package actionledger

import "github.com/dipjyotimetia/personal-agent-os/internal/contracts"

// State is the PA-06 action state (actions.state CHECK).
type State string

const (
	StateProposed         State = "proposed"
	StateAwaitingApproval State = "awaiting_approval"
	StateAuthorized       State = "authorized"
	StateDispatching      State = "dispatching"
	StateConfirmed        State = "confirmed"
	StateRejected         State = "rejected"
	StateUnknown          State = "unknown"
	StateManualReview     State = "manual_review"
	// StateRetryAuthorized exists in the contract but is disabled: the DB
	// constraint actions_retry_disabled rejects it (PA-06 "off by default").
	StateRetryAuthorized State = "retry_authorized"
	StateDenied          State = "denied"
	StateExpired         State = "expired"
	StateCancelled       State = "cancelled"
)

// AllStates lists every state.
func AllStates() []State {
	return []State{StateProposed, StateAwaitingApproval, StateAuthorized, StateDispatching, StateConfirmed,
		StateRejected, StateUnknown, StateManualReview, StateRetryAuthorized, StateDenied, StateExpired, StateCancelled}
}

// Final reports whether s is a final evidence/no-dispatch state.
func (s State) Final() bool {
	switch s {
	case StateConfirmed, StateRejected, StateDenied, StateExpired, StateCancelled:
		return true
	}
	return false
}

// transitions is the Go mirror of the DB trigger pa_actions_guard
// (role checks live in the DB). There is deliberately no edge into
// dispatching except from authorized, and none into retry_authorized.
var transitions = map[State][]State{
	StateProposed:         {StateAwaitingApproval, StateAuthorized, StateDenied, StateExpired, StateCancelled},
	StateAwaitingApproval: {StateAuthorized, StateDenied, StateExpired, StateCancelled},
	StateAuthorized:       {StateDispatching, StateExpired, StateCancelled},
	StateDispatching:      {StateConfirmed, StateRejected, StateUnknown},
	StateUnknown:          {StateConfirmed, StateRejected, StateManualReview},
	StateManualReview:     {StateConfirmed, StateRejected},
}

// CanTransition reports whether from -> to is an allowed edge.
func CanTransition(from, to State) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// DecisionEffect maps an action state to the approval decision reported to
// the runtime barrier (runtime.ActionPort.Decision): still deciding = ask;
// authorized at some point = allow (the decision, not the effect outcome);
// denied/expired/cancelled = deny. Unknown values deny (fail closed).
func DecisionEffect(s State) contracts.Effect {
	switch s {
	case StateProposed, StateAwaitingApproval:
		return contracts.EffectAsk
	case StateAuthorized, StateDispatching, StateConfirmed, StateRejected, StateUnknown, StateManualReview:
		return contracts.EffectAllow
	}
	return contracts.EffectDeny
}
