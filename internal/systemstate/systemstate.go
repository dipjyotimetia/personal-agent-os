// Package systemstate is the PA-20 read side of the halt/restore fence
// (pa.system_state). W0-02 needs only the reader: contracts.FenceReader for
// the outbox dispatcher and ReadTx for activities that must read the fence
// inside their own transaction (contracts.md lock order "system fence ->
// ...", first statement of the transaction). Halt, resume and restore
// writes, and the independent witness (PA-20-A05), belong to later PA-20
// slices; nothing here can change the fence.
//
// Every failure is reported as an error and callers MUST fail closed
// ("state unknown" is never "not halted").
package systemstate

import (
	"context"
	"errors"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

// ErrUnavailable is returned when the fence cannot be read or is invalid.
var ErrUnavailable = errors.New("systemstate: fence unavailable")

const readSQL = `SELECT halted, mutation_enabled, halt_generation, restore_epoch, revision
	FROM system_state WHERE singleton`

// ReadTx reads the singleton fence using db (a pool, connection or the
// caller's transaction). The result is validated; an invalid or missing row
// is ErrUnavailable.
func ReadTx(ctx context.Context, db store.DBTX) (contracts.SystemState, error) {
	var s contracts.SystemState
	err := db.QueryRow(ctx, readSQL).Scan(&s.Halted, &s.MutationEnabled, &s.HaltGeneration, &s.RestoreEpoch, &s.Revision)
	if err != nil {
		return contracts.SystemState{}, errors.Join(ErrUnavailable, err)
	}
	if s.Validate() != nil {
		return contracts.SystemState{}, ErrUnavailable
	}
	return s, nil
}

// LockShareTx reads the fence as the first step of the contracts.md lock
// order and holds a FOR SHARE row lock on the singleton until tx ends
// (pa_fence_share(), migration 00005), so a concurrent supervisor
// halt/restore update serializes strictly before or after the caller. tx
// must be a transaction of pa_broker or pa_api. Fails closed.
func LockShareTx(ctx context.Context, tx store.DBTX) (contracts.SystemState, error) {
	var s contracts.SystemState
	err := tx.QueryRow(ctx, `SELECT halted, mutation_enabled, halt_generation, restore_epoch, revision FROM pa_fence_share()`).
		Scan(&s.Halted, &s.MutationEnabled, &s.HaltGeneration, &s.RestoreEpoch, &s.Revision)
	if err != nil {
		return contracts.SystemState{}, errors.Join(ErrUnavailable, err)
	}
	if s.Validate() != nil {
		return contracts.SystemState{}, ErrUnavailable
	}
	return s, nil
}

// Reader implements contracts.FenceReader over a DBTX.
type Reader struct{ DB store.DBTX }

var _ contracts.FenceReader = Reader{}

// Current returns the current fence or an error (fail closed).
func (r Reader) Current(ctx context.Context) (contracts.SystemState, error) {
	if r.DB == nil {
		return contracts.SystemState{}, ErrUnavailable
	}
	return ReadTx(ctx, r.DB)
}
