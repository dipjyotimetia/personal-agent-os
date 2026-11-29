// Package effecttest is the independent mock external-effect service of
// W0-03d (PA-19-A02 style independent effect recorder) and its broker
// adapter. It is a test-fake package: production code must never import it
// (internal/archtest).
//
// The Server is a separate HTTP server on a loopback listener with its own
// in-memory store (not the application database, not the ledger). It is
// deliberately NOT idempotent: every applied write request is counted, so a
// blind retry by the broker would be visible as a second effect. Faults are
// injected per request: commit-then-disconnect, delayed commit after the
// client timed out, 5xx before commit, commit-then-5xx (ambiguous),
// definitive rejection and an unavailable observation endpoint. The only
// read path (GET by provider idempotency key) never changes the store.
//
// No real external network: the adapter maps only the synthetic origin
// capabilities.MockTargetOrigin to the loopback server URL.
package effecttest

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker"
	"github.com/dipjyotimetia/personal-agent-os/internal/capabilities"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/reconciliation"
)

// Fault is a per-request server fault.
type Fault int

const (
	FaultNone Fault = iota
	// FaultCommitThenDisconnect applies the effect, then drops the
	// connection without any response.
	FaultCommitThenDisconnect
	// FaultDelayedCommit sleeps Delay (longer than the client timeout),
	// then applies the effect; the client has already given up.
	FaultDelayedCommit
	// Fault5xxNoCommit returns 503 without applying.
	Fault5xxNoCommit
	// FaultCommitThen5xx applies the effect, then returns 500 (ambiguous).
	FaultCommitThen5xx
	// FaultRejectDefinitive returns 422 {"status":"rejected","applied":false}
	// without applying (provider contract: definitive no effect).
	FaultRejectDefinitive
	// FaultMalformedResult applies the effect and returns an oversized,
	// malformed body.
	FaultMalformedResult
)

// Effect is one applied write as recorded by the independent store.
type Effect struct {
	Seq        int
	Key        string
	BodyDigest contracts.Digest
	ReceiptID  string
	At         time.Time
}

// Server is the independent mock provider.
type Server struct {
	mu            sync.Mutex
	key           []byte
	effects       []Effect
	writes        int
	observations  int
	writeFaults   []Fault
	observeFaults []bool // true = unavailable
	inflight      atomic.Int64
	srv           *httptest.Server
	// Delay is used by FaultDelayedCommit.
	Delay time.Duration
}

// NewServer starts the mock provider on a loopback listener.
func NewServer() *Server {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	s := &Server{key: k, Delay: 600 * time.Millisecond}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/notes", s.write)
	mux.HandleFunc("GET /v1/effects/{key}", s.observe)
	s.srv = httptest.NewServer(mux)
	return s
}

// URL is the loopback base URL.
func (s *Server) URL() string { return s.srv.URL }

// Close stops the server after in-flight handlers finish.
func (s *Server) Close() {
	s.WaitIdle()
	s.srv.Close()
}

// InjectWrite queues faults for the next write requests (FIFO).
func (s *Server) InjectWrite(f ...Fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeFaults = append(s.writeFaults, f...)
}

// InjectObserveUnavailable makes the next n observations return 503.
func (s *Server) InjectObserveUnavailable(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < n; i++ {
		s.observeFaults = append(s.observeFaults, true)
	}
}

// WaitIdle waits for every in-flight handler (including delayed commits).
func (s *Server) WaitIdle() {
	for s.inflight.Load() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
}

// EffectsFor counts applied effects for a provider key.
func (s *Server) EffectsFor(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.effects {
		if e.Key == key {
			n++
		}
	}
	return n
}

// TotalEffects counts all applied effects.
func (s *Server) TotalEffects() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.effects)
}

// WriteRequests counts write requests received (applied or not).
func (s *Server) WriteRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

// Observations counts read-only observation requests.
func (s *Server) Observations() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.observations
}

func (s *Server) credentialFor(lease, providerKey string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(lease + "|" + providerKey))
	return "Mock " + hex.EncodeToString(m.Sum(nil))
}

func (s *Server) write(w http.ResponseWriter, r *http.Request) {
	s.inflight.Add(1)
	defer s.inflight.Add(-1)
	key := r.Header.Get("Idempotency-Key")
	lease := r.Header.Get("X-PA-Lease")
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	s.mu.Lock()
	s.writes++
	f := FaultNone
	if len(s.writeFaults) > 0 {
		f, s.writeFaults = s.writeFaults[0], s.writeFaults[1:]
	}
	s.mu.Unlock()
	if err != nil || !strings.HasPrefix(key, "pa-") || !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte(s.credentialFor(lease, key))) {
		http.Error(w, `{"status":"unauthorized","applied":false}`, http.StatusUnauthorized)
		return
	}
	apply := func() Effect {
		s.mu.Lock()
		defer s.mu.Unlock()
		e := Effect{Seq: len(s.effects) + 1, Key: key, BodyDigest: contracts.SHA256(body), At: time.Now().UTC()}
		e.ReceiptID = "rcpt-" + hex.EncodeToString(e.BodyDigest[:6]) + "-" + itoa(e.Seq)
		s.effects = append(s.effects, e)
		return e
	}
	switch f {
	case Fault5xxNoCommit:
		http.Error(w, `{"status":"unavailable"}`, http.StatusServiceUnavailable)
		return
	case FaultRejectDefinitive:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"status":"rejected","applied":false}`))
		return
	case FaultDelayedCommit:
		time.Sleep(s.Delay)
		e := apply()
		writeJSON(w, http.StatusCreated, map[string]string{"receipt_id": e.ReceiptID, "status": "applied"})
		return
	}
	e := apply()
	switch f {
	case FaultCommitThenDisconnect:
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				_ = c.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	case FaultCommitThen5xx:
		http.Error(w, `{"status":"internal"}`, http.StatusInternalServerError)
	case FaultMalformedResult:
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"receipt_id":"` + strings.Repeat("x", 5000) + `"`))
	default:
		writeJSON(w, http.StatusCreated, map[string]string{"receipt_id": e.ReceiptID, "status": "applied"})
	}
}

func (s *Server) observe(w http.ResponseWriter, r *http.Request) {
	s.inflight.Add(1)
	defer s.inflight.Add(-1)
	key := r.PathValue("key")
	s.mu.Lock()
	s.observations++
	unavailable := false
	if len(s.observeFaults) > 0 {
		unavailable, s.observeFaults = s.observeFaults[0], s.observeFaults[1:]
	}
	var found *Effect
	for i := range s.effects {
		if s.effects[i].Key == key {
			e := s.effects[i]
			found = &e
			break
		}
	}
	s.mu.Unlock()
	if unavailable {
		http.Error(w, `{"status":"unavailable"}`, http.StatusServiceUnavailable)
		return
	}
	if found == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"status": "absent"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "applied", "receipt_id": found.ReceiptID})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// Credentials is the synthetic broker CredentialSource: an HMAC bound to
// (lease, provider key), verifiable only by this mock server.
type Credentials struct{ Server *Server }

// ForLease implements broker.CredentialSource.
func (c Credentials) ForLease(_ context.Context, l broker.LeaseBinding) (broker.Credential, error) {
	if c.Server == nil || l.LeaseID.Validate() != nil || l.ProviderKey == "" {
		return broker.Credential{}, errors.New("effecttest: no credential")
	}
	return broker.NewCredential(l.LeaseID.String() + " " + c.Server.credentialFor(l.LeaseID.String(), l.ProviderKey)), nil
}

// Adapter is the broker adapter for the mock provider: exactly one HTTP
// request per Execute, no retry, no redirects, bounded response.
type Adapter struct {
	Server  *Server
	Timeout time.Duration // default 300ms
	client  *http.Client
	once    sync.Once
	// Sends counts Execute calls that issued a request (adapter-side count,
	// cross-checked against the independent server store).
	mu    sync.Mutex
	sends int
}

var (
	_ broker.Adapter          = (*Adapter)(nil)
	_ reconciliation.Observer = (*Adapter)(nil)
)

// Version is the adapter version recorded with observations.
func (*Adapter) Version() string { return "effecttest.v1" }

func (a *Adapter) http() *http.Client {
	a.once.Do(func() {
		t := a.Timeout
		if t <= 0 {
			t = 300 * time.Millisecond
		}
		tr := &http.Transport{DisableKeepAlives: true, Proxy: nil, MaxResponseHeaderBytes: 4096}
		a.client = &http.Client{Timeout: t, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	})
	return a.client
}

// Sends returns how many requests the adapter issued.
func (a *Adapter) Sends() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sends
}

func (a *Adapter) endpoint(t contracts.Target) (string, bool) {
	// Exact mapping of the synthetic origin only (no arbitrary model URL).
	if a.Server == nil || t.Origin != capabilities.MockTargetOrigin {
		return "", false
	}
	if t.Path == "/v1/notes" && t.Method == "POST" && t.Operation == capabilities.OpMockNotesAppend {
		return a.Server.URL() + t.Path, true
	}
	return "", false
}

// Execute implements broker.Adapter.
func (a *Adapter) Execute(ctx context.Context, act actionledger.CanonicalAction, providerKey string, cred broker.Credential) broker.Result {
	url, ok := a.endpoint(act.Destination)
	if !ok {
		return broker.Result{Kind: broker.ResultUnknown, Reason: "adapter_refused"}
	}
	body, err := act.ArgsJSON()
	if err != nil {
		return broker.Result{Kind: broker.ResultUnknown, Reason: "adapter_refused"}
	}
	lease, auth, _ := strings.Cut(cred.Value(), " ")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return broker.Result{Kind: broker.ResultUnknown, Reason: "adapter_refused"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", providerKey)
	req.Header.Set("X-PA-Lease", lease)
	req.Header.Set("Authorization", auth)
	a.mu.Lock()
	a.sends++
	a.mu.Unlock()
	resp, err := a.http().Do(req)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return broker.Result{Kind: broker.ResultUnknown, Reason: "timeout"}
		}
		return broker.Result{Kind: broker.ResultUnknown, Reason: "transport_error"}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if err != nil {
		return broker.Result{Kind: broker.ResultUnknown, Reason: "transport_error"}
	}
	if len(raw) > 1024 {
		return broker.Result{Kind: broker.ResultUnknown, Reason: "result_oversize"}
	}
	switch {
	case resp.StatusCode == http.StatusCreated:
		res, err := capabilities.MockCatalog()[capabilities.OpMockNotesAppend].Result.Parse(raw)
		if err != nil || res["status"] != "applied" {
			return broker.Result{Kind: broker.ResultUnknown, Reason: "malformed_result"}
		}
		return broker.Result{Kind: broker.ResultApplied, ReceiptID: res["receipt_id"].(string), Status: "applied"}
	case resp.StatusCode == http.StatusUnprocessableEntity && string(raw) == `{"status":"rejected","applied":false}`:
		// Provider contract: 422 with applied=false is a definitive no-effect.
		return broker.Result{Kind: broker.ResultRejected, Status: "rejected"}
	case resp.StatusCode >= 500:
		return broker.Result{Kind: broker.ResultUnknown, Reason: "server_error"}
	default:
		// Including 401: not proof of no effect for a mutation (PA-10).
		return broker.Result{Kind: broker.ResultUnknown, Reason: "ambiguous_response"}
	}
}

// Observe implements reconciliation.Observer: a read-only GET by provider
// key. It never writes.
func (a *Adapter) Observe(ctx context.Context, act actionledger.CanonicalAction, providerKey string) (reconciliation.Observed, error) {
	if _, ok := a.endpoint(act.Destination); !ok {
		return reconciliation.Observed{Kind: actionledger.ObsInconclusive, Status: "adapter_refused"}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.Server.URL()+"/v1/effects/"+providerKey, nil)
	if err != nil {
		return reconciliation.Observed{}, err
	}
	resp, err := a.http().Do(req)
	if err != nil {
		return reconciliation.Observed{Kind: actionledger.ObsInconclusive, Status: "transport_error"}, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1025))
	var body map[string]string
	_ = json.Unmarshal(raw, &body)
	switch {
	case resp.StatusCode == http.StatusOK && body["status"] == "applied":
		return reconciliation.Observed{Kind: actionledger.ObsEffect, ReceiptID: body["receipt_id"], Status: "applied"}, nil
	case resp.StatusCode == http.StatusNotFound && body["status"] == "absent":
		return reconciliation.Observed{Kind: actionledger.ObsNoEffect, Status: "absent"}, nil
	}
	return reconciliation.Observed{Kind: actionledger.ObsInconclusive, Status: "unavailable"}, nil
}
