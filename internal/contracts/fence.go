package contracts

import "errors"

// ErrInvalidFence is returned for negative fence generations.
var ErrInvalidFence = errors.New("contracts: invalid fence")

// Fence is the halt/restore fence captured when authority was issued
// (PA-20, INV-10). Both generations are >= 0, matching
// system_state CHECK (halt_generation >= 0, restore_epoch >= 0).
type Fence struct {
	RestoreEpoch   int64 `json:"restore_epoch"`
	HaltGeneration int64 `json:"halt_generation"`
}

// Validate rejects negative generations.
func (f Fence) Validate() error {
	if f.RestoreEpoch < 0 || f.HaltGeneration < 0 {
		return ErrInvalidFence
	}
	return nil
}

// StaleAgainst reports whether f no longer matches current. A fence is stale
// if either generation differs in any direction (a captured value greater
// than current indicates a restore rollback and is equally invalid). Invalid
// fences are always stale.
func (f Fence) StaleAgainst(current Fence) bool {
	if f.Validate() != nil || current.Validate() != nil {
		return true
	}
	return f != current
}

// SystemState is the PA-20 system_state projection returned by FenceReader.
// Initial state is halted with mutations disabled.
type SystemState struct {
	Halted          bool  `json:"halted"`
	MutationEnabled bool  `json:"mutation_enabled"`
	HaltGeneration  int64 `json:"halt_generation"`
	RestoreEpoch    int64 `json:"restore_epoch"`
	Revision        int64 `json:"revision"`
}

// Fence returns the current fence of s.
func (s SystemState) Fence() Fence {
	return Fence{RestoreEpoch: s.RestoreEpoch, HaltGeneration: s.HaltGeneration}
}

// Validate rejects negative generations and revision < 1; a halted state
// with mutations enabled is inconsistent.
func (s SystemState) Validate() error {
	if s.Fence().Validate() != nil || s.Revision < 1 || (s.Halted && s.MutationEnabled) {
		return ErrInvalidFence
	}
	return nil
}
