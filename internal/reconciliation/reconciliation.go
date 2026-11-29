// Package reconciliation resolves unknown external outcomes by read-only
// observation (PA-06 ReconciliationWorkflow semantics, executed as a plain
// service in W0-03d). It never re-sends, never compensates and never
// authorizes: it only records observations and applies the ledger's
// evidence rules (effect => confirmed, definitive no effect => rejected,
// inconclusive => stays unknown, escalated to manual_review after a bound).
package reconciliation

import (
	"context"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

// Observed is a read-only provider observation keyed by the stable
// provider idempotency key.
type Observed struct {
	Kind      string // actionledger.ObsEffect / ObsNoEffect / ObsInconclusive
	ReceiptID string
	Status    string
}

// Observer is the read-only half of an adapter (PA-06 Adapter.Observe). It
// must not mutate the provider.
type Observer interface {
	Observe(ctx context.Context, a actionledger.CanonicalAction, providerKey string) (Observed, error)
	Version() string
}

// Reconciler applies observations to unknown/manual_review actions.
type Reconciler struct {
	DB       store.Pool // pa_broker
	Ledger   *actionledger.Ledger
	Observer Observer
	// SettleWindow: a no_effect observation is definitive only if the
	// attempt never started its external request, or started at least this
	// long ago (a delayed in-flight request could still land). Default 1m.
	SettleWindow time.Duration
	// MaxInconclusive inconclusive observations escalate to manual_review
	// (default 3).
	MaxInconclusive int
	Now             func() time.Time
}

// ErrNotReconcilable is returned for actions that are not unknown/manual_review.
var ErrNotReconcilable = contracts.NewError(contracts.CodeConflict, "action not awaiting reconciliation")

// Reconcile observes the provider for one action and records the result.
// It returns the resulting action state.
func (r *Reconciler) Reconcile(ctx context.Context, actionID contracts.UUID) (actionledger.State, error) {
	if r == nil || r.DB == nil || r.Ledger == nil || r.Observer == nil {
		return "", actionledger.ErrFenceUnknown
	}
	row, err := actionledger.GetTx(ctx, r.DB, actionID)
	if err != nil {
		return "", err
	}
	if row.State != actionledger.StateUnknown && row.State != actionledger.StateManualReview {
		return row.State, ErrNotReconcilable
	}
	att, started, _, ok, err := actionledger.AttemptOf(ctx, r.DB, actionID)
	if err != nil {
		return "", err
	}
	if !ok {
		return row.State, ErrNotReconcilable
	}
	a, err := actionledger.Decode(row.Canonical)
	if err != nil {
		return "", err
	}
	obs, oerr := r.Observer.Observe(ctx, a, actionledger.IdempotencyKey(a.ID))
	kind := obs.Kind
	if oerr != nil || (kind != actionledger.ObsEffect && kind != actionledger.ObsNoEffect) {
		kind = actionledger.ObsInconclusive
	}
	now := time.Now().UTC()
	if r.Now != nil {
		now = r.Now().UTC()
	}
	settle := r.SettleWindow
	if settle <= 0 {
		settle = time.Minute
	}
	evidence := map[string]string{"status": safe(obs.Status)}
	if kind == actionledger.ObsNoEffect && started != nil && now.Sub(*started) < settle {
		// Not yet definitive: a delayed request may still be applied.
		kind = actionledger.ObsInconclusive
		evidence["note"] = "within_settle_window"
	}
	if kind == actionledger.ObsEffect && obs.ReceiptID != "" {
		evidence["receipt_id"] = safe(obs.ReceiptID)
	}
	max := r.MaxInconclusive
	if max <= 0 {
		max = 3
	}
	escalate := false
	if kind == actionledger.ObsInconclusive {
		var n int
		if err := r.DB.QueryRow(ctx, `SELECT count(*) FROM reconciliation_observations
			WHERE attempt_id = $1 AND observation = 'inconclusive'`, att.ID.String()).Scan(&n); err != nil {
			return "", err
		}
		escalate = n+1 >= max
	}
	o := actionledger.Observation{Kind: kind, Source: actionledger.SourceProviderQuery,
		AdapterVersion: r.Observer.Version(), Evidence: evidence}
	if err := r.Ledger.Observe(ctx, actionID, att.ID, o, escalate); err != nil {
		return "", err
	}
	after, err := actionledger.GetTx(ctx, r.DB, actionID)
	if err != nil {
		return "", err
	}
	return after.State, nil
}

// safe bounds and restricts observation strings to identifier-like bytes.
func safe(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			b[i] = '_'
		}
	}
	if len(b) == 0 {
		return "none"
	}
	return string(b)
}
