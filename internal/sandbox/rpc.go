package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// RPC is the supervisor's narrow, broker-only HTTP/JSON API served on a
// protected Unix socket (contracts.md: "RPC role auth mTLS or protected Unix
// socket"). Callers are authenticated by kernel peer credentials (Linux
// SO_PEERCRED); there is no TCP listener. Bodies are strict JSON (unknown
// fields such as image, mounts, privileged or network are rejected).
type RPC struct {
	Sup       *Supervisor
	Workspace *WorkspaceIO
	// Peer returns the authenticated peer UID of r (false if unknown).
	Peer func(r *http.Request) (uint32, bool)
	// BrokerUIDs may call lease operations; OperatorUIDs may also halt/reset
	// (host emergency CLI).
	BrokerUIDs, OperatorUIDs map[uint32]bool
}

type leaseReq struct {
	LeaseID contracts.UUID `json:"lease_id"`
}

func (r leaseReq) Validate() error { return r.LeaseID.Validate() }

type renewReq struct {
	LeaseID contracts.UUID  `json:"lease_id"`
	Fence   contracts.Fence `json:"fence"`
}

func (r renewReq) Validate() error {
	if r.LeaseID.Validate() != nil || r.Fence.Validate() != nil {
		return ErrInvalidRequest
	}
	return nil
}

type execReq struct {
	LeaseID contracts.UUID  `json:"lease_id"`
	Fence   contracts.Fence `json:"fence"`
	Exec    ExecRequest     `json:"exec"`
}

func (r execReq) Validate() error {
	if r.LeaseID.Validate() != nil || r.Fence.Validate() != nil || r.Exec.Validate() != nil {
		return ErrInvalidRequest
	}
	return nil
}

type importReq struct {
	LeaseID contracts.UUID `json:"lease_id"`
	Ref     contracts.Ref  `json:"ref"`
}

func (r importReq) Validate() error {
	if r.LeaseID.Validate() != nil || r.Ref.Validate() != nil {
		return ErrInvalidRequest
	}
	return nil
}

type exportReq struct {
	LeaseID contracts.UUID `json:"lease_id"`
	Name    string         `json:"name"`
}

func (r exportReq) Validate() error {
	if r.LeaseID.Validate() != nil || !exportNameRe.MatchString(r.Name) {
		return ErrInvalidRequest
	}
	return nil
}

type haltReq struct {
	Fence contracts.Fence `json:"fence"`
}

func (r haltReq) Validate() error { return r.Fence.Validate() }

type resetReq struct {
	ProfileID string `json:"profile_id"`
}

func (r resetReq) Validate() error {
	if !identRe.MatchString(r.ProfileID) {
		return ErrInvalidRequest
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	var de *contracts.DomainError
	if !errors.As(err, &de) || de == nil {
		de = errRuntime
	}
	out := de.WithCorrelation(contracts.NewV7())
	writeJSON(w, out.HTTPStatus(), out)
}

// ServeHTTP routes one RPC.
func (h *RPC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		writeErr(w, errInvalid)
		return
	}
	uid, ok := uint32(0), false
	if h.Peer != nil {
		uid, ok = h.Peer(r)
	}
	operator := ok && h.OperatorUIDs[uid]
	broker := ok && (h.BrokerUIDs[uid] || operator)
	if !broker {
		writeErr(w, contracts.NewError(contracts.CodeUnauthenticated, "peer not authorized"))
		return
	}
	ctx := r.Context()
	decode := func(v any) bool {
		if err := contracts.DecodeStrict(r.Body, v); err != nil {
			writeErr(w, errInvalid)
			return false
		}
		return true
	}
	switch r.URL.Path {
	case "/v1/acquire":
		var req AcquireRequest
		if decode(&req) {
			h.respond(w, func() (any, error) { return h.Sup.Acquire(ctx, req) })
		}
	case "/v1/renew":
		var req renewReq
		if decode(&req) {
			h.respond(w, func() (any, error) { return h.Sup.Renew(ctx, req.LeaseID, req.Fence) })
		}
	case "/v1/stop":
		var req leaseReq
		if decode(&req) {
			h.respond(w, func() (any, error) { return struct{}{}, h.Sup.Stop(ctx, req.LeaseID) })
		}
	case "/v1/status":
		var req leaseReq
		if decode(&req) {
			h.respond(w, func() (any, error) { return h.Sup.Status(ctx, req.LeaseID) })
		}
	case "/v1/exec":
		var req execReq
		if decode(&req) {
			h.respond(w, func() (any, error) { return h.Sup.ExecAndEnforce(ctx, req.LeaseID, req.Fence, req.Exec) })
		}
	case "/v1/import":
		var req importReq
		if decode(&req) && h.workspaceOK(w) {
			h.respond(w, func() (any, error) { return struct{}{}, h.Workspace.Import(ctx, req.LeaseID, req.Ref) })
		}
	case "/v1/export":
		var req exportReq
		if decode(&req) && h.workspaceOK(w) {
			h.respond(w, func() (any, error) { return h.Workspace.Export(ctx, req.LeaseID, req.Name) })
		}
	case "/v1/halt", "/v1/reset":
		if !operator {
			writeErr(w, contracts.NewError(contracts.CodeForbidden, "operator only"))
			return
		}
		if r.URL.Path == "/v1/halt" {
			var req haltReq
			if decode(&req) {
				h.respond(w, func() (any, error) { return struct{}{}, h.Sup.Halt(ctx, req.Fence) })
			}
			return
		}
		var req resetReq
		if decode(&req) {
			h.respond(w, func() (any, error) { return struct{}{}, h.Sup.Reset(ctx, req.ProfileID) })
		}
	default:
		writeErr(w, contracts.NewError(contracts.CodeNotFound, "unknown operation"))
	}
}

func (h *RPC) workspaceOK(w http.ResponseWriter) bool {
	if h.Workspace == nil {
		writeErr(w, contracts.NewError(contracts.CodeUnavailable, "workspace store not configured"))
		return false
	}
	return true
}

func (h *RPC) respond(w http.ResponseWriter, f func() (any, error)) {
	v, err := f()
	if err != nil {
		if errors.Is(err, ErrWorkspaceName) || errors.Is(err, ErrWorkspaceEscape) || errors.Is(err, ErrWorkspaceSize) ||
			errors.Is(err, ErrWorkspaceDigest) {
			err = contracts.NewError(contracts.CodeForbidden, "workspace path or size rejected")
		}
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// ExecAndEnforce runs Exec and stops the sandbox if the exec hit its wall
// timeout (left-over processes are not trusted to exit on their own).
func (s *Supervisor) ExecAndEnforce(ctx context.Context, id contracts.UUID, fence contracts.Fence, req ExecRequest) (ExecResult, error) {
	res, err := s.Exec(ctx, id, fence, req)
	if err == nil && res.TimedOut {
		s.mu.Lock()
		if jl, ok := s.st.Leases[id.String()]; ok && !jl.Lease.State.Terminal() {
			s.terminateLocked(ctx, id.String(), StateFailed, "exec_wall_timeout")
			_ = s.deps.Journal.Save(s.st)
		}
		s.mu.Unlock()
	}
	return res, err
}
