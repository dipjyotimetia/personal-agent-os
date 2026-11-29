package sandbox

import (
	"errors"
	"path"
	"strings"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// LeaseState is the sandbox_leases.state enum.
type LeaseState string

const (
	StateProvisioning LeaseState = "provisioning"
	StateActive       LeaseState = "active"
	StateStopping     LeaseState = "stopping"
	StateStopped      LeaseState = "stopped"
	StateExpired      LeaseState = "expired"
	StateFailed       LeaseState = "failed"
)

// AllLeaseStates lists every valid state.
func AllLeaseStates() []LeaseState {
	return []LeaseState{StateProvisioning, StateActive, StateStopping, StateStopped, StateExpired, StateFailed}
}

// Terminal reports whether s is a final state (stopped, expired, failed).
func (s LeaseState) Terminal() bool {
	return s == StateStopped || s == StateExpired || s == StateFailed
}

var transitions = map[LeaseState][]LeaseState{
	StateProvisioning: {StateActive, StateStopping, StateExpired, StateFailed},
	StateActive:       {StateStopping, StateExpired, StateFailed},
	StateStopping:     {StateStopped, StateExpired, StateFailed},
}

// CanTransition reports whether from -> to is a legal lease transition.
// Terminal states never change; there is no transition back to active
// (an expired or stopped lease is never revived; acquire a new one).
func CanTransition(from, to LeaseState) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// AcquireRequest is the broker's request for a new lease (PA-08 interface
// plus OwnerID, required by the owner-scoped sandbox_leases row). It
// carries no image, command, mount, port, privilege or network field.
type AcquireRequest struct {
	OwnerID   contracts.UUID  `json:"owner_id"`
	ProfileID string          `json:"profile_id"`
	RunID     contracts.UUID  `json:"run_id"`
	AccountID *contracts.UUID `json:"account_id,omitempty"`
	Quota     Quota           `json:"quota"`
	TTL       time.Duration   `json:"ttl_ns"`
	Fence     contracts.Fence `json:"fence"`
}

// ErrInvalidRequest is returned for a structurally invalid request.
var ErrInvalidRequest = errors.New("sandbox: invalid request")

// Validate checks structure only (not authorization).
func (r AcquireRequest) Validate() error {
	if r.OwnerID.Validate() != nil || r.RunID.Validate() != nil || !identRe.MatchString(r.ProfileID) ||
		r.Quota.Validate() != nil || r.TTL <= 0 || r.Fence.Validate() != nil {
		return ErrInvalidRequest
	}
	if r.AccountID != nil && r.AccountID.Validate() != nil {
		return ErrInvalidRequest
	}
	return nil
}

// SandboxLease is the supervisor's lease record (sandbox_leases row).
type SandboxLease struct {
	ID              contracts.UUID   `json:"id"`
	OwnerID         contracts.UUID   `json:"owner_id"`
	RunID           contracts.UUID   `json:"run_id"`
	ProfileID       string           `json:"profile_id"`
	ProfileRevision int64            `json:"profile_revision"`
	Domain          Domain           `json:"domain"`
	AccountID       *contracts.UUID  `json:"account_id,omitempty"`
	TemplateDigest  contracts.Digest `json:"template_digest"`
	Instance        string           `json:"sandbox_instance"`
	State           LeaseState       `json:"state"`
	Quota           Quota            `json:"quota"`
	TTL             time.Duration    `json:"ttl_ns"`
	ExpiresAt       time.Time        `json:"expires_at"`
	Deadline        time.Time        `json:"deadline"`
	Endpoint        string           `json:"endpoint"`
	Fence           contracts.Fence  `json:"fence"`
	Generation      int64            `json:"generation"`
	LastHeartbeat   time.Time        `json:"last_heartbeat"`
}

// ExpiredAt reports whether the lease's TTL or hard deadline has passed.
func (l SandboxLease) ExpiredAt(now time.Time) bool {
	return !now.Before(l.ExpiresAt) || !now.Before(l.Deadline)
}

// SandboxStatus is the Status result: the recorded lease and whether the
// runtime reports its instance alive.
type SandboxStatus struct {
	Lease    SandboxLease      `json:"lease"`
	Alive    bool              `json:"alive"`
	Reason   string            `json:"reason,omitempty"`   // last transition reason
	Evidence map[string]string `json:"evidence,omitempty"` // counters recorded at teardown
}

// ExecRequest runs argv inside an existing sandbox. Cwd must be inside the
// scratch workspace (/work); argv is passed as a vector, never through a
// host shell.
type ExecRequest struct {
	Argv    []string      `json:"argv"`
	Cwd     string        `json:"cwd"`
	Timeout time.Duration `json:"timeout_ns"`
}

// WorkDir is the in-sandbox scratch mount point.
const WorkDir = "/work"

// Validate checks argv and cwd shape.
func (e ExecRequest) Validate() error {
	if len(e.Argv) == 0 || len(e.Argv) > 256 || e.Timeout < 0 {
		return ErrInvalidRequest
	}
	total := 0
	for _, a := range e.Argv {
		if strings.IndexByte(a, 0) >= 0 {
			return ErrInvalidRequest
		}
		total += len(a)
	}
	if total > 64<<10 || e.Argv[0] == "" {
		return ErrInvalidRequest
	}
	cwd := e.Cwd
	if cwd == "" {
		cwd = WorkDir
	}
	if !path.IsAbs(cwd) || path.Clean(cwd) != cwd || (cwd != WorkDir && !strings.HasPrefix(cwd, WorkDir+"/")) {
		return ErrInvalidRequest
	}
	return nil
}

// ExecResult is the bounded result of Exec.
type ExecResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    []byte `json:"stdout"`
	Stderr    []byte `json:"stderr"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timed_out"`
}

// Domain errors (contracts.md error contract; safe messages only).
var (
	errInvalid         = contracts.NewError(contracts.CodeInvalid, "invalid sandbox request")
	errUnknownProfile  = contracts.NewError(contracts.CodeNotFound, "unknown sandbox profile")
	errProfileDisabled = contracts.NewError(contracts.CodeForbidden, "sandbox profile disabled")
	errCredentials     = contracts.NewError(contracts.CodeForbidden, "account credentials not allowed in this domain")
	errQuota           = contracts.NewError(contracts.CodeForbidden, "quota exceeds profile")
	errExecDenied      = contracts.NewError(contracts.CodeForbidden, "exec not allowed for profile")
	errStaleFence      = contracts.NewError(contracts.CodeConflict, "stale fence")
	errHalted          = contracts.NewError(contracts.CodeHalted, "system halted")
	errFenceUnknown    = contracts.NewError(contracts.CodeUnavailable, "fence unavailable")
	errStoreDown       = contracts.NewError(contracts.CodeUnavailable, "lease store unavailable")
	errBlocked         = contracts.NewError(contracts.CodeUnavailable, "supervisor blocked")
	errRuntime         = contracts.NewError(contracts.CodeUnavailable, "sandbox runtime failure")
	errNotFound        = contracts.NewError(contracts.CodeNotFound, "lease not found")
	errExpired         = contracts.NewError(contracts.CodeExpired, "lease expired or terminal")
	errCapacity        = contracts.NewError(contracts.CodeConflict, "sandbox capacity exhausted")
)

// ErrStaleFence is returned by a LeaseStore when the DB fence no longer
// matches (or the system is halted) at insert time.
var ErrStaleFence = errors.New("sandbox: stale fence")
