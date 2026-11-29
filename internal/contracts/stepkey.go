package contracts

import "errors"

// ErrInvalidStepKey is returned for a zero run or non-positive step number.
var ErrInvalidStepKey = errors.New("contracts: invalid step key")

// StepKey identifies one step of a run (PA-02/PA-04 ContextBuilder,
// action key (run, step, ordinal)).
//
// StepNo is 1-based: the zero value is invalid, consistent with "zero ID
// invalid" and revisions >= 1, so an unset StepNo can never alias step one.
type StepKey struct {
	RunID  UUID  `json:"run_id"`
	StepNo int32 `json:"step_no"`
}

// Validate rejects a zero RunID or StepNo < 1.
func (k StepKey) Validate() error {
	if k.RunID.Validate() != nil || k.StepNo < 1 {
		return ErrInvalidStepKey
	}
	return nil
}
