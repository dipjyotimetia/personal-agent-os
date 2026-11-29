package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Reason codes recorded for every proxy decision (no payload, no URL query).
const (
	ReasonAllowed          = "allowed"
	ReasonMethod           = "method_denied"
	ReasonUpgrade          = "upgrade_denied"
	ReasonBody             = "request_body_denied"
	ReasonNotAbsolute      = "target_not_absolute"
	ReasonScheme           = "scheme_denied"
	ReasonUserinfo         = "userinfo_denied"
	ReasonPort             = "port_denied"
	ReasonHost             = "host_invalid"
	ReasonResolve          = "resolve_failed"
	ReasonPrivateDest      = "private_destination_denied"
	ReasonDial             = "dial_failed"
	ReasonPeerMismatch     = "peer_mismatch"
	ReasonUpstream         = "upstream_failed"
	ReasonResponseTooLarge = "response_too_large"
)

// Resolver resolves a host name. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc dials exactly the pinned destination. The default dials it with
// net.Dialer and verifies the connected peer; tests may substitute a dialer
// that records the pinned address.
type DialFunc func(ctx context.Context, pinned netip.AddrPort) (net.Conn, error)

// Decision is one logged proxy decision.
type Decision struct {
	Method string
	Host   string
	Pinned netip.AddrPort
	Reason string
	Status int
}

// Config configures a Proxy. Zero values select safe defaults.
type Config struct {
	Resolver         Resolver        // required
	Dial             DialFunc        // default: DialPinned
	AllowedPorts     map[uint16]bool // default: {80, 443}
	MaxResponseBytes int64           // default: 50 MiB (contracts file cap)
	Timeout          time.Duration   // whole-request timeout, default 30s
	RootCAs          *x509.CertPool  // nil: system roots
	Log              func(Decision)  // optional
}

// DefaultMaxResponseBytes is the contracts.md per-file cap (50 MiB).
const DefaultMaxResponseBytes = 50 << 20

// Proxy is an http.Handler implementing the controlled retrieval policy.
type Proxy struct {
	cfg Config
}

// ErrNoResolver is returned by New without a resolver.
var ErrNoResolver = errors.New("egress: resolver required")

// New returns a Proxy with defaults applied.
func New(cfg Config) (*Proxy, error) {
	if cfg.Resolver == nil {
		return nil, ErrNoResolver
	}
	if cfg.Dial == nil {
		cfg.Dial = DialPinned
	}
	if cfg.AllowedPorts == nil {
		cfg.AllowedPorts = map[uint16]bool{80: true, 443: true}
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &Proxy{cfg: cfg}, nil
}

// NewServer wraps p in an http.Server with bounded header size/time.
func NewServer(p *Proxy) *http.Server {
	return &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    32 << 10,
		IdleTimeout:       30 * time.Second,
	}
}

// ErrDestinationDenied is returned by DialPinned for a non-public target.
var ErrDestinationDenied = errors.New("egress: destination denied")

// DialPinned dials exactly pinned over TCP, re-checks the address class
// before dialing and verifies the connected peer equals pinned.
func DialPinned(ctx context.Context, pinned netip.AddrPort) (net.Conn, error) {
	if !AddrAllowed(pinned.Addr()) {
		return nil, ErrDestinationDenied
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", pinned.String())
	if err != nil {
		return nil, err
	}
	ra, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || ra.AddrPort().Addr().Unmap() != pinned.Addr() || ra.AddrPort().Port() != pinned.Port() {
		_ = c.Close()
		return nil, ErrDestinationDenied
	}
	return c, nil
}

var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// Credential-bearing headers are never forwarded: public retrieval is
// unauthenticated by construction (INV-02/INV-07).
var strippedRequest = []string{"Authorization", "Cookie", "Proxy-Authorization"}
var strippedResponse = []string{"Set-Cookie", "Set-Cookie2"}

func (p *Proxy) deny(w http.ResponseWriter, d Decision, status int, reason string) {
	d.Reason, d.Status = reason, status
	if p.cfg.Log != nil {
		p.cfg.Log(d)
	}
	http.Error(w, "egress denied: "+reason, status)
}

// ServeHTTP enforces the policy for one proxied request.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d := Decision{Method: r.Method}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// Includes CONNECT: no tunnels of any kind.
		p.deny(w, d, http.StatusMethodNotAllowed, ReasonMethod)
		return
	}
	if r.Header.Get("Upgrade") != "" || headerHasToken(r.Header, "Connection", "upgrade") ||
		r.Header.Get("Sec-WebSocket-Key") != "" {
		p.deny(w, d, http.StatusForbidden, ReasonUpgrade)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		p.deny(w, d, http.StatusForbidden, ReasonBody)
		return
	}
	u := r.URL
	if u == nil || !u.IsAbs() || u.Host == "" || u.Opaque != "" {
		p.deny(w, d, http.StatusBadRequest, ReasonNotAbsolute)
		return
	}
	if u.User != nil {
		p.deny(w, d, http.StatusForbidden, ReasonUserinfo)
		return
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		p.deny(w, d, http.StatusForbidden, ReasonScheme)
		return
	}
	host := u.Hostname()
	d.Host = host
	port, ok := targetPort(u, scheme)
	if !ok || !p.cfg.AllowedPorts[port] {
		p.deny(w, d, http.StatusForbidden, ReasonPort)
		return
	}
	if host == "" || strings.ContainsAny(host, "%/\\@ ") {
		p.deny(w, d, http.StatusBadRequest, ReasonHost)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), p.cfg.Timeout)
	defer cancel()

	addrs, reason := p.resolve(ctx, host)
	if reason != "" {
		status := http.StatusForbidden
		if reason == ReasonResolve {
			status = http.StatusBadGateway
		}
		p.deny(w, d, status, reason)
		return
	}
	pinned := netip.AddrPortFrom(addrs[0], port)
	d.Pinned = pinned

	out, err := http.NewRequestWithContext(ctx, r.Method, u.String(), nil)
	if err != nil {
		p.deny(w, d, http.StatusBadRequest, ReasonNotAbsolute)
		return
	}
	copyHeaders(out.Header, r.Header)
	for _, h := range strippedRequest {
		out.Header.Del(h)
	}
	out.Host = u.Host

	var (
		dialMu  sync.Mutex
		dialErr error
	)
	tr := &http.Transport{
		Proxy: nil, // never consult proxy environment variables
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := p.cfg.Dial(ctx, pinned)
			if err != nil {
				dialMu.Lock()
				dialErr = err
				dialMu.Unlock()
			}
			return c, err
		},
		TLSClientConfig:        &tls.Config{ServerName: host, RootCAs: p.cfg.RootCAs, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      false,
		MaxResponseHeaderBytes: 64 << 10,
		ResponseHeaderTimeout:  p.cfg.Timeout,
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(out)
	if err != nil {
		dialMu.Lock()
		defer dialMu.Unlock()
		switch {
		case errors.Is(dialErr, ErrDestinationDenied):
			p.deny(w, d, http.StatusForbidden, ReasonPeerMismatch)
		case dialErr != nil:
			p.deny(w, d, http.StatusBadGateway, ReasonDial)
		default:
			p.deny(w, d, http.StatusBadGateway, ReasonUpstream)
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.ContentLength > p.cfg.MaxResponseBytes {
		p.deny(w, d, http.StatusBadGateway, ReasonResponseTooLarge)
		return
	}
	copyHeaders(w.Header(), resp.Header)
	for _, h := range strippedResponse {
		w.Header().Del(h)
	}
	w.WriteHeader(resp.StatusCode)
	d.Reason, d.Status = ReasonAllowed, resp.StatusCode
	n, _ := io.Copy(w, io.LimitReader(resp.Body, p.cfg.MaxResponseBytes))
	if n == p.cfg.MaxResponseBytes {
		var one [1]byte
		if m, _ := resp.Body.Read(one[:]); m > 0 {
			d.Reason = ReasonResponseTooLarge
			if p.cfg.Log != nil {
				p.cfg.Log(d)
			}
			// Abort the client connection so truncation is never silent.
			panic(http.ErrAbortHandler)
		}
	}
	if p.cfg.Log != nil {
		p.cfg.Log(d)
	}
}

// resolve returns the destination addresses or a denial reason. An IP
// literal is checked directly; a name is resolved exactly once and every
// answer must be public (a single private answer denies the request).
func (p *Proxy) resolve(ctx context.Context, host string) ([]netip.Addr, string) {
	if a, err := netip.ParseAddr(host); err == nil {
		if !AddrAllowed(a) {
			return nil, ReasonPrivateDest
		}
		return []netip.Addr{a}, ""
	}
	if strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".")
	}
	if host == "" || strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return nil, ReasonPrivateDest
	}
	addrs, err := p.cfg.Resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, ReasonResolve
	}
	for _, a := range addrs {
		if !AddrAllowed(a) {
			return nil, ReasonPrivateDest
		}
	}
	return addrs, ""
}

func targetPort(u *url.URL, scheme string) (uint16, bool) {
	ps := u.Port()
	if ps == "" {
		if scheme == "https" {
			return 443, true
		}
		return 80, true
	}
	n, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint16(n), true
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

func copyHeaders(dst, src http.Header) {
	drop := map[string]bool{}
	for _, h := range hopByHop {
		drop[h] = true
	}
	for _, v := range src.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			drop[http.CanonicalHeaderKey(strings.TrimSpace(t))] = true
		}
	}
	for k, vs := range src {
		if drop[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}
