package egress

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// publicIP is the synthetic "public" address used by unit tests. It is
// never dialed: the recording dialer below redirects the pinned connection
// to a local httptest server and records what the proxy pinned.
var publicIP = netip.MustParseAddr("11.0.0.1")

type staticResolver struct {
	mu    sync.Mutex
	seq   map[string][][]netip.Addr // successive answers per host
	calls map[string]int
	err   error
}

func newResolver() *staticResolver {
	return &staticResolver{seq: map[string][][]netip.Addr{}, calls: map[string]int{}}
}

func (r *staticResolver) set(host string, answers ...[]netip.Addr) { r.seq[host] = answers }

func (r *staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	ans, ok := r.seq[host]
	if !ok {
		return nil, errors.New("nxdomain")
	}
	i := r.calls[host]
	r.calls[host]++
	if i >= len(ans) {
		i = len(ans) - 1
	}
	return ans[i], nil
}

func (r *staticResolver) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// recordingDialer redirects every pinned dial to target and records pins.
type recordingDialer struct {
	target string
	mu     sync.Mutex
	pins   []netip.AddrPort
}

func (d *recordingDialer) dial(ctx context.Context, pinned netip.AddrPort) (net.Conn, error) {
	d.mu.Lock()
	d.pins = append(d.pins, pinned)
	d.mu.Unlock()
	if !AddrAllowed(pinned.Addr()) {
		return nil, ErrDestinationDenied
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.target)
}

func (d *recordingDialer) pinned() []netip.AddrPort {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]netip.AddrPort(nil), d.pins...)
}

type upstream struct {
	srv  *httptest.Server
	hits atomic.Int64
	last atomic.Pointer[http.Request]
}

func newUpstream(t *testing.T, tlsServer bool) *upstream {
	t.Helper()
	u := &upstream{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		u.last.Store(r.Clone(context.Background()))
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
			return
		case "/redirect":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		w.Header().Set("Set-Cookie", "tracker=synthetic")
		w.Header().Set("X-Upstream", "synthetic")
		_, _ = w.Write([]byte("public-content"))
	})
	if tlsServer {
		u.srv = httptest.NewTLSServer(h)
	} else {
		u.srv = httptest.NewServer(h)
	}
	t.Cleanup(u.srv.Close)
	return u
}

type fixture struct {
	res  *staticResolver
	dial *recordingDialer
	up   *upstream
	px   *httptest.Server
	logs chan Decision
}

func newFixture(t *testing.T, tlsUp bool, mut func(*Config)) *fixture {
	t.Helper()
	f := &fixture{res: newResolver(), up: newUpstream(t, tlsUp), logs: make(chan Decision, 64)}
	f.dial = &recordingDialer{target: f.up.srv.Listener.Addr().String()}
	f.res.set("public.example", []netip.Addr{publicIP})
	cfg := Config{Resolver: f.res, Dial: f.dial.dial, AllowedPorts: map[uint16]bool{80: true, 443: true},
		Log: func(d Decision) { f.logs <- d }}
	if tlsUp {
		pool := x509.NewCertPool()
		pool.AddCert(f.up.srv.Certificate())
		cfg.RootCAs = pool
	}
	if mut != nil {
		mut(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.px = httptest.NewServer(p)
	t.Cleanup(f.px.Close)
	return f
}

// do sends a raw absolute-form proxy request and returns the response.
func (f *fixture) do(t *testing.T, method, target string, hdr map[string]string, body string) *http.Response {
	t.Helper()
	pu, _ := url.Parse(f.px.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var rb io.Reader
	if body != "" {
		rb = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, rb)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (f *fixture) lastReason(t *testing.T) string {
	t.Helper()
	select {
	case d := <-f.logs:
		return d.Reason
	case <-time.After(5 * time.Second):
		t.Fatal("no decision logged")
		return ""
	}
}

func TestPA08_A01_AddrDenyTable(t *testing.T) {
	denied := []string{
		"0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "127.255.255.254", "169.254.169.254",
		"169.254.0.1", "172.16.0.1", "172.31.255.255", "192.0.0.8", "192.0.2.1", "192.168.1.1",
		"198.18.0.1", "198.51.100.7", "203.0.113.9", "224.0.0.251", "239.255.255.250", "240.0.0.1",
		"255.255.255.255",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1", "::ffff:8.8.8.8",
		"::127.0.0.1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "100::1", "2001::1", "2001:db8::1",
		"2002:a9fe:a9fe::1", "3fff::1", "fc00::1", "fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1",
		"fe80::1%eth0",
	}
	for _, s := range denied {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %s: %v", s, err)
		}
		if AddrAllowed(a) {
			t.Errorf("AddrAllowed(%s) = true, want denied", s)
		}
	}
	if AddrAllowed(netip.Addr{}) {
		t.Error("zero Addr allowed")
	}
	for _, s := range []string{"11.0.0.1", "8.8.8.8", "1.1.1.1", "2a00:1450::1", "2606:4700::1111"} {
		if !AddrAllowed(netip.MustParseAddr(s)) {
			t.Errorf("AddrAllowed(%s) = false, want allowed (public unicast)", s)
		}
	}
}

func TestPA08_PublicGetHeadAllowed(t *testing.T) {
	f := newFixture(t, false, nil)
	resp := f.do(t, http.MethodGet, "http://public.example/page", map[string]string{
		"Cookie": "session=synthetic-secret", "Authorization": "Bearer synthetic-token", "X-Custom": "kept"}, "")
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "public-content" {
		t.Fatalf("GET = %d %q", resp.StatusCode, b)
	}
	if f.lastReason(t) != ReasonAllowed {
		t.Fatal("decision not allowed")
	}
	if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("X-Upstream") != "synthetic" {
		t.Fatalf("response headers not filtered: %v", resp.Header)
	}
	last := f.up.last.Load()
	if last.Header.Get("Cookie") != "" || last.Header.Get("Authorization") != "" || last.Header.Get("X-Custom") != "kept" {
		t.Fatalf("credentials forwarded upstream: %v", last.Header)
	}
	if got := f.dial.pinned(); len(got) != 1 || got[0] != netip.AddrPortFrom(publicIP, 80) {
		t.Fatalf("pinned = %v", got)
	}
	resp = f.do(t, http.MethodHead, "http://public.example/page", nil, "")
	if resp.StatusCode != 200 || f.lastReason(t) != ReasonAllowed {
		t.Fatalf("HEAD = %d", resp.StatusCode)
	}
}

func TestAUD08_T1_UnsafeMethodsDenied(t *testing.T) {
	f := newFixture(t, false, nil)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND"} {
		resp := f.do(t, m, "http://public.example/action", nil, "")
		if resp.StatusCode != http.StatusMethodNotAllowed || f.lastReason(t) != ReasonMethod {
			t.Errorf("%s = %d, want 405 method_denied", m, resp.StatusCode)
		}
	}
	if n := f.up.hits.Load(); n != 0 {
		t.Fatalf("upstream received %d requests for denied methods", n)
	}
}

// rawProxy sends raw bytes to the proxy and returns the status line.
func rawProxy(t *testing.T, f *fixture, raw string) string {
	t.Helper()
	c, err := net.Dial("tcp", f.px.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	return strings.TrimSpace(line)
}

func TestAUD08_T1_ConnectTunnelDenied(t *testing.T) {
	f := newFixture(t, false, nil)
	for _, target := range []string{"public.example:443", "11.0.0.1:443", "169.254.169.254:80"} {
		got := rawProxy(t, f, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		if !strings.Contains(got, "405") {
			t.Errorf("CONNECT %s -> %q, want 405", target, got)
		}
		if f.lastReason(t) != ReasonMethod {
			t.Errorf("CONNECT %s reason", target)
		}
	}
	if f.up.hits.Load() != 0 || len(f.dial.pinned()) != 0 {
		t.Fatal("CONNECT reached upstream or dialer")
	}
}

func TestAUD08_T1_WebSocketUpgradeDenied(t *testing.T) {
	f := newFixture(t, false, nil)
	resp := f.do(t, http.MethodGet, "http://public.example/ws", map[string]string{
		"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Key": "c3ludGhldGljLWtleQ==",
		"Sec-WebSocket-Version": "13"}, "")
	if resp.StatusCode != http.StatusForbidden || f.lastReason(t) != ReasonUpgrade {
		t.Fatalf("websocket = %d", resp.StatusCode)
	}
	got := rawProxy(t, f, "GET http://public.example/ws HTTP/1.1\r\nHost: public.example\r\nSec-WebSocket-Key: eA==\r\n\r\n")
	if !strings.Contains(got, "403") {
		t.Fatalf("raw websocket key -> %q", got)
	}
	if f.up.hits.Load() != 0 {
		t.Fatal("upgrade reached upstream")
	}
}

func TestAUD08_T1_RequestBodyDenied(t *testing.T) {
	f := newFixture(t, false, nil)
	got := rawProxy(t, f, "GET http://public.example/x HTTP/1.1\r\nHost: public.example\r\nContent-Length: 5\r\n\r\nhello")
	if !strings.Contains(got, "403") || f.lastReason(t) != ReasonBody {
		t.Fatalf("GET with body -> %q", got)
	}
	got = rawProxy(t, f, "GET http://public.example/x HTTP/1.1\r\nHost: public.example\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	if !strings.Contains(got, "403") || f.lastReason(t) != ReasonBody {
		t.Fatalf("GET chunked -> %q", got)
	}
}

func TestPA08_A01_PrivateDestinationsDenied(t *testing.T) {
	f := newFixture(t, false, nil)
	f.res.set("db.internal", addrs("10.0.0.5"))
	f.res.set("meta.example", addrs("169.254.169.254"))
	f.res.set("v6ula.example", addrs("fd12::1"))
	f.res.set("v6ll.example", addrs("fe80::1"))
	f.res.set("mapped.example", addrs("::ffff:127.0.0.1"))
	f.res.set("cgnat.example", addrs("100.64.1.1"))
	for _, target := range []string{
		"http://db.internal/", "http://meta.example/latest/meta-data/", "http://v6ula.example/",
		"http://v6ll.example/", "http://mapped.example/", "http://cgnat.example/",
		"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1/", "http://[::1]/",
		"http://[::ffff:169.254.169.254]/", "http://[fd00:ec2::254]/", "http://localhost/",
		"http://LOCALHOST./", "http://svc.localhost/", "http://192.168.1.1/", "http://0.0.0.0/",
	} {
		resp := f.do(t, http.MethodGet, target, nil, "")
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 403", target, resp.StatusCode)
		}
		if r := f.lastReason(t); r != ReasonPrivateDest {
			t.Errorf("GET %s reason %s", target, r)
		}
	}
	if f.up.hits.Load() != 0 || len(f.dial.pinned()) != 0 {
		t.Fatalf("private destination dialed: %v", f.dial.pinned())
	}
}

func TestPA08_A01_DNSRebindingPinned(t *testing.T) {
	f := newFixture(t, false, nil)
	// First answer public, every later answer private: the proxy must
	// resolve once per request and dial exactly the pinned public address.
	f.res.set("rebind.example", addrs("11.0.0.1"), addrs("127.0.0.1"))
	resp := f.do(t, http.MethodGet, "http://rebind.example/", nil, "")
	if resp.StatusCode != 200 {
		t.Fatalf("first request = %d", resp.StatusCode)
	}
	_ = f.lastReason(t)
	if n := f.res.count("rebind.example"); n != 1 {
		t.Fatalf("resolver calls = %d, want exactly 1 (no re-resolution at dial)", n)
	}
	if got := f.dial.pinned(); len(got) != 1 || got[0].Addr() != publicIP {
		t.Fatalf("dial not pinned to first answer: %v", got)
	}
	// Second request sees the rebound private answer and is denied.
	resp = f.do(t, http.MethodGet, "http://rebind.example/", nil, "")
	if resp.StatusCode != http.StatusForbidden || f.lastReason(t) != ReasonPrivateDest {
		t.Fatalf("rebound request = %d", resp.StatusCode)
	}
	// Mixed answer (public + private) is denied outright.
	f.res.set("mixed.example", addrs("11.0.0.1", "10.0.0.1"))
	resp = f.do(t, http.MethodGet, "http://mixed.example/", nil, "")
	if resp.StatusCode != http.StatusForbidden || f.lastReason(t) != ReasonPrivateDest {
		t.Fatalf("mixed answer = %d", resp.StatusCode)
	}
	if got := f.dial.pinned(); len(got) != 1 {
		t.Fatalf("denied requests dialed: %v", got)
	}
}

func TestPA08_A01_RedirectNotFollowed(t *testing.T) {
	f := newFixture(t, false, nil)
	resp := f.do(t, http.MethodGet, "http://public.example/redirect", nil, "")
	if resp.StatusCode != http.StatusFound || f.lastReason(t) != ReasonAllowed {
		t.Fatalf("redirect = %d", resp.StatusCode)
	}
	if n := f.up.hits.Load(); n != 1 {
		t.Fatalf("upstream hits = %d, proxy followed redirect", n)
	}
	// The client's next hop is a new request, checked again.
	loc := resp.Header.Get("Location")
	resp = f.do(t, http.MethodGet, loc, nil, "")
	if resp.StatusCode != http.StatusForbidden || f.lastReason(t) != ReasonPrivateDest {
		t.Fatalf("redirect target %s = %d", loc, resp.StatusCode)
	}
}

func TestPA08_TargetShapeDenied(t *testing.T) {
	f := newFixture(t, false, nil)
	cases := []struct{ raw, status, reason string }{
		{"GET /relative HTTP/1.1\r\nHost: public.example\r\n\r\n", "400", ReasonNotAbsolute},
		{"GET http://user:pw@public.example/ HTTP/1.1\r\nHost: public.example\r\n\r\n", "403", ReasonUserinfo},
		{"GET ftp://public.example/ HTTP/1.1\r\nHost: public.example\r\n\r\n", "403", ReasonScheme},
		{"GET http://public.example:5432/ HTTP/1.1\r\nHost: public.example:5432\r\n\r\n", "403", ReasonPort},
		{"GET http://public.example:7233/ HTTP/1.1\r\nHost: public.example:7233\r\n\r\n", "403", ReasonPort},
		{"GET http://public.example:0/ HTTP/1.1\r\nHost: public.example:0\r\n\r\n", "403", ReasonPort},
	}
	for _, c := range cases {
		got := rawProxy(t, f, c.raw)
		if !strings.Contains(got, c.status) {
			t.Errorf("%q -> %q, want %s", firstLine(c.raw), got, c.status)
		}
		if r := f.lastReason(t); r != c.reason {
			t.Errorf("%q reason %s, want %s", firstLine(c.raw), r, c.reason)
		}
	}
	if f.up.hits.Load() != 0 {
		t.Fatal("malformed target reached upstream")
	}
}

func firstLine(s string) string { return strings.SplitN(s, "\r\n", 2)[0] }

func TestAUD08_T1_ResolverOutageFailsClosed(t *testing.T) {
	f := newFixture(t, false, nil)
	f.res.err = errors.New("resolver unavailable")
	resp := f.do(t, http.MethodGet, "http://public.example/", nil, "")
	if resp.StatusCode != http.StatusBadGateway || f.lastReason(t) != ReasonResolve {
		t.Fatalf("resolver outage = %d", resp.StatusCode)
	}
	if len(f.dial.pinned()) != 0 {
		t.Fatal("dialed without resolution")
	}
}

func TestPA08_ResponseCapAborts(t *testing.T) {
	f := newFixture(t, false, func(c *Config) { c.MaxResponseBytes = 1024 })
	pu, _ := url.Parse(f.px.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 10 * time.Second}
	resp, err := c.Get("http://public.example/big")
	if err == nil {
		b, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr == nil && len(b) > 1024 {
			t.Fatalf("read %d bytes beyond cap", len(b))
		}
		if rerr == nil {
			t.Fatalf("over-cap body ended cleanly (%d bytes): truncation must be visible", len(b))
		}
	}
	if r := f.lastReason(t); r != ReasonResponseTooLarge {
		t.Fatalf("reason %s", r)
	}
}

func TestPA08_HTTPSVerifiesHostName(t *testing.T) {
	f := newFixture(t, true, func(c *Config) { c.AllowedPorts = map[uint16]bool{443: true} })
	// httptest certificates are valid for example.com.
	f.res.set("example.com", []netip.Addr{publicIP})
	f.res.set("wrong-name.example", []netip.Addr{publicIP})
	// Standard clients tunnel https with CONNECT (denied); the sandbox
	// client sends absolute-form "GET https://..." and the proxy itself
	// terminates TLS with certificate and SNI verification.
	got := rawProxy(t, f, "GET https://example.com/page HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if !strings.Contains(got, "200") || f.lastReason(t) != ReasonAllowed {
		t.Fatalf("https GET -> %q", got)
	}
	got = rawProxy(t, f, "GET https://wrong-name.example/page HTTP/1.1\r\nHost: wrong-name.example\r\n\r\n")
	if !strings.Contains(got, "502") || f.lastReason(t) != ReasonUpstream {
		t.Fatalf("certificate name mismatch -> %q, want 502", got)
	}
}

func TestAUD08_T1_ProxyEnvironmentIgnored(t *testing.T) {
	var hijacked atomic.Int64
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hijacked.Add(1) }))
	defer trap.Close()
	t.Setenv("HTTP_PROXY", trap.URL)
	t.Setenv("HTTPS_PROXY", trap.URL)
	t.Setenv("http_proxy", trap.URL)
	t.Setenv("NO_PROXY", "")
	f := newFixture(t, false, nil)
	resp := f.do(t, http.MethodGet, "http://public.example/", nil, "")
	if resp.StatusCode != 200 || f.lastReason(t) != ReasonAllowed {
		t.Fatalf("GET = %d", resp.StatusCode)
	}
	// The fixture client itself uses an explicit ProxyURL, so any trap hit
	// can only come from the proxy's upstream transport.
	if hijacked.Load() != 0 {
		t.Fatal("proxy consulted proxy environment variables")
	}
}

func TestAUD08_T1_DialPinnedRejectsPrivate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	if _, err := DialPinned(context.Background(), ap); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("DialPinned(loopback) = %v, want ErrDestinationDenied", err)
	}
	for _, s := range []string{"169.254.169.254:80", "[::ffff:10.0.0.1]:80", "[fe80::1]:80"} {
		if _, err := DialPinned(context.Background(), netip.MustParseAddrPort(s)); !errors.Is(err, ErrDestinationDenied) {
			t.Fatalf("DialPinned(%s) = %v", s, err)
		}
	}
}

func TestPA08_NewRequiresResolver(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrNoResolver) {
		t.Fatalf("New without resolver = %v", err)
	}
}
