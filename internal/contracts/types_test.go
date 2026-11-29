package contracts

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	tOwner   = MustParseUUID("0000000a-0000-4000-8000-00000000000a")
	tOther   = MustParseUUID("0000000b-0000-4000-8000-00000000000b")
	tCapA    = MustParseUUID("000000ca-0000-4000-8000-0000000000ca")
	tCapB    = MustParseUUID("000000cb-0000-4000-8000-0000000000cb")
	tAccount = MustParseUUID("000000ac-0000-4000-8000-0000000000ac")
	tNow     = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
)

func validAuth() AuthContext {
	return AuthContext{
		Principal:            Principal{OwnerID: tOwner, SubjectID: NewV4(), Role: RoleOwner, Channel: ChannelWeb},
		SessionID:            NewV4(),
		AuthenticationMethod: AuthMethodPasskey,
		AuthTime:             tNow,
	}
}

func TestAUD01_T1_AuthContextValidate(t *testing.T) {
	if err := validAuth().Validate(); err != nil {
		t.Fatal(err)
	}
	mut := []func(*AuthContext){
		func(a *AuthContext) { a.Principal.OwnerID = UUID{} },
		func(a *AuthContext) { a.Principal.SubjectID = UUID{} },
		func(a *AuthContext) { a.SessionID = UUID{} },
		func(a *AuthContext) { a.Principal.Role = "admin" },
		func(a *AuthContext) { a.Principal.Role = "" },
		func(a *AuthContext) { a.Principal.Channel = "model" },
		func(a *AuthContext) { a.AuthenticationMethod = "password" },
		func(a *AuthContext) { a.AuthTime = time.Time{} },
	}
	for i, m := range mut {
		a := validAuth()
		m(&a)
		if a.Validate() == nil {
			t.Errorf("mutation %d validated", i)
		}
	}
}

func validScope() Scope {
	acct := tAccount
	return Scope{OwnerID: tOwner, AccountID: &acct, ResourceIDs: []string{"cal:primary", "cal:work"},
		Purpose: "calendar.sync", CapabilityIDs: []UUID{tCapA, tCapB}, Deadline: tNow.Add(time.Hour)}
}

func TestAUD01_T1_InvalidScopeRejected(t *testing.T) {
	if err := validScope().Validate(); err != nil {
		t.Fatal(err)
	}
	mut := []func(*Scope){
		func(s *Scope) { s.OwnerID = UUID{} },
		func(s *Scope) { z := UUID{}; s.AccountID = &z },
		func(s *Scope) { s.ResourceIDs = []string{"a", "a"} },
		func(s *Scope) { s.ResourceIDs = []string{""} },
		func(s *Scope) { s.ResourceIDs = []string{"has space"} },
		func(s *Scope) { s.Purpose = "" },
		func(s *Scope) { s.Purpose = "Any*" },
		func(s *Scope) { s.CapabilityIDs = []UUID{tCapA, tCapA} },
		func(s *Scope) { s.CapabilityIDs = []UUID{{}} },
		func(s *Scope) { s.Deadline = time.Time{} },
	}
	for i, m := range mut {
		s := validScope()
		m(&s)
		if s.Validate() == nil || !s.IsEmpty() {
			t.Errorf("mutation %d validated or non-empty", i)
		}
	}
	s := validScope()
	s.CapabilityIDs = nil
	if !s.IsEmpty() {
		t.Error("scope without capabilities not empty")
	}
}

func TestPA15_ScopeIntersect(t *testing.T) {
	a := validScope()
	b := validScope()
	b.ResourceIDs = []string{"cal:work", "cal:other"}
	b.CapabilityIDs = []UUID{tCapB}
	b.Deadline = tNow.Add(time.Minute)
	got := Intersect(a, b)
	if got.IsEmpty() || !slices.Equal(got.ResourceIDs, []string{"cal:work"}) ||
		!slices.Equal(got.CapabilityIDs, []UUID{tCapB}) || !got.Deadline.Equal(b.Deadline) ||
		got.AccountID == nil || *got.AccountID != tAccount {
		t.Fatalf("intersect = %+v", got)
	}
	if !got.Within(a) || !got.Within(b) {
		t.Fatal("intersection not within inputs")
	}
	if !Intersect(b, a).Within(got) || !got.Within(Intersect(b, a)) {
		t.Fatal("intersect not commutative")
	}

	// Empty intersection denies.
	c := validScope()
	c.CapabilityIDs = []UUID{NewV4()}
	if !Intersect(a, c).IsEmpty() {
		t.Error("disjoint capabilities not empty")
	}
	o := validScope()
	o.OwnerID = tOther
	if !Intersect(a, o).IsEmpty() {
		t.Error("owner mismatch not empty")
	}
	p := validScope()
	p.Purpose = "calendar.other"
	if !Intersect(a, p).IsEmpty() {
		t.Error("purpose mismatch not empty")
	}
	if !Intersect(a, Scope{}).IsEmpty() {
		t.Error("invalid input not empty")
	}
	// Account narrows to nil (no account) on mismatch or absence; never widens.
	n := validScope()
	n.AccountID = nil
	if r := Intersect(a, n); r.AccountID != nil {
		t.Error("account widened")
	}
	m := validScope()
	other := NewV4()
	m.AccountID = &other
	if r := Intersect(a, m); r.AccountID != nil {
		t.Error("mismatched account kept")
	}
	// Mutating result does not alias inputs.
	r := Intersect(a, a)
	*r.AccountID = NewV4()
	if *a.AccountID != tAccount {
		t.Error("intersection aliases input account")
	}
	if !a.ExpiredAt(a.Deadline) || a.ExpiredAt(tNow) {
		t.Error("ExpiredAt wrong")
	}
}

func TestPA01_A01_StaleFence(t *testing.T) {
	cur := Fence{RestoreEpoch: 2, HaltGeneration: 5}
	if cur.StaleAgainst(cur) {
		t.Fatal("current fence stale")
	}
	for _, f := range []Fence{{2, 4}, {2, 6}, {1, 5}, {3, 5}, {-1, 5}, {2, -1}} {
		if !f.StaleAgainst(cur) {
			t.Errorf("fence %+v not stale against %+v", f, cur)
		}
	}
	if (Fence{-1, 0}).Validate() == nil {
		t.Error("negative fence valid")
	}
	if (SystemState{Halted: true, MutationEnabled: true, Revision: 1}).Validate() == nil {
		t.Error("halted+mutation state valid")
	}
	if (SystemState{Halted: true}).Validate() == nil {
		t.Error("revision 0 valid")
	}
}

func TestStepKey(t *testing.T) {
	if (StepKey{RunID: NewV7(), StepNo: 1}).Validate() != nil {
		t.Fatal("valid step key rejected")
	}
	for _, k := range []StepKey{{RunID: NewV7(), StepNo: 0}, {RunID: NewV7(), StepNo: -1}, {StepNo: 1}} {
		if k.Validate() == nil {
			t.Errorf("%+v valid", k)
		}
	}
}

func validTarget() Target {
	return Target{Origin: "https://api.example.test", Path: "/v1/events", Method: "POST", Operation: "calendar.events.insert"}
}

func TestPA01_A01_UnknownTargetRejected(t *testing.T) {
	good := []Target{
		validTarget(),
		{Origin: "https://api.example.test:8443", Path: "/", Method: "GET", Operation: "x"},
		{Origin: "https://a.b.example", Path: "/a%20b/c~d", Method: "DELETE", Operation: "a.b_c", ResourceID: "cal:primary"},
	}
	for _, g := range good {
		if err := g.Validate(); err != nil {
			t.Errorf("%+v rejected", g)
		}
	}
	mut := map[string]func(*Target){
		"http":            func(t *Target) { t.Origin = "http://api.example.test" },
		"upper host":      func(t *Target) { t.Origin = "https://API.example.test" },
		"upper scheme":    func(t *Target) { t.Origin = "HTTPS://api.example.test" },
		"userinfo":        func(t *Target) { t.Origin = "https://user@api.example.test" },
		"origin path":     func(t *Target) { t.Origin = "https://api.example.test/" },
		"default port":    func(t *Target) { t.Origin = "https://api.example.test:443" },
		"port zero lead":  func(t *Target) { t.Origin = "https://api.example.test:0443" },
		"port range":      func(t *Target) { t.Origin = "https://api.example.test:70000" },
		"empty port":      func(t *Target) { t.Origin = "https://api.example.test:" },
		"ipv4":            func(t *Target) { t.Origin = "https://127.0.0.1" },
		"ipv6":            func(t *Target) { t.Origin = "https://[::1]" },
		"trailing dot":    func(t *Target) { t.Origin = "https://api.example.test." },
		"fragment":        func(t *Target) { t.Path = "/v1#x" },
		"query":           func(t *Target) { t.Path = "/v1?x=1" },
		"no slash":        func(t *Target) { t.Path = "v1" },
		"dotdot":          func(t *Target) { t.Path = "/v1/../admin" },
		"dot":             func(t *Target) { t.Path = "/v1/./x" },
		"double slash":    func(t *Target) { t.Path = "/v1//x" },
		"trailing slash":  func(t *Target) { t.Path = "/v1/" },
		"encoded slash":   func(t *Target) { t.Path = "/v1%2Fx" },
		"encoded dot":     func(t *Target) { t.Path = "/%2E%2E/x" },
		"lower pct":       func(t *Target) { t.Path = "/a%2fb" },
		"bad pct":         func(t *Target) { t.Path = "/a%G0" },
		"short pct":       func(t *Target) { t.Path = "/a%2" },
		"method":          func(t *Target) { t.Method = "CONNECT" },
		"lower method":    func(t *Target) { t.Method = "post" },
		"empty op":        func(t *Target) { t.Operation = "" },
		"op upper":        func(t *Target) { t.Operation = "Calendar.insert" },
		"op wildcard":     func(t *Target) { t.Operation = "calendar.*" },
		"resource space":  func(t *Target) { t.ResourceID = "a b" },
		"resource length": func(t *Target) { t.ResourceID = strings.Repeat("a", 257) },
		"empty origin":    func(t *Target) { t.Origin = "" },
	}
	for name, m := range mut {
		tg := validTarget()
		m(&tg)
		if tg.Validate() == nil {
			t.Errorf("%s: %+v accepted", name, tg)
		}
	}
}

// FuzzTargetValidate: any accepted target is consistent with net/url parsing
// (scheme https, host equal to origin host, path unchanged, no userinfo,
// query or fragment) and Validate never panics.
func FuzzTargetValidate(f *testing.F) {
	f.Add("https://api.example.test", "/v1/events", "POST", "calendar.events.insert", "")
	f.Add("https://a.b:8443", "/a%20b", "GET", "x.y", "r:1")
	f.Add("https://user@evil", "/../x", "GET", "op", "")
	f.Add("http://x", "//x", "get", "", "a b")
	f.Fuzz(func(t *testing.T, origin, path, method, op, res string) {
		tg := Target{Origin: origin, Path: path, Method: method, Operation: op, ResourceID: res}
		if tg.Validate() != nil {
			return
		}
		u, err := url.Parse(origin + path)
		if err != nil {
			t.Fatalf("accepted target does not parse: %q%q: %v", origin, path, err)
		}
		if u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
			t.Fatalf("accepted unsafe url %q", origin+path)
		}
		if "https://"+u.Host != origin || strings.ToLower(u.Host) != u.Host {
			t.Fatalf("origin mismatch %q vs host %q", origin, u.Host)
		}
		if u.EscapedPath() != path {
			t.Fatalf("path not normalized: %q vs %q", path, u.EscapedPath())
		}
		if !slices.Contains(AllowedMethods(), method) {
			t.Fatalf("method %q", method)
		}
	})
}

func TestRefValidate(t *testing.T) {
	r := Ref{ID: NewV7(), Digest: SHA256([]byte("x")), Labels: LabelEnvelope{Integrity: IntegrityDerived, Confidentiality: ConfidentialityPersonal, Residency: ResidencyLocalOnly}}
	if r.Validate() != nil {
		t.Fatal("valid ref rejected")
	}
	for i, m := range []func(*Ref){
		func(r *Ref) { r.ID = UUID{} },
		func(r *Ref) { r.Digest = Digest{} },
		func(r *Ref) { r.Labels.Residency = "" },
	} {
		c := r
		m(&c)
		if c.Validate() == nil {
			t.Errorf("mutation %d validated", i)
		}
	}
}

func validLease() CapabilityLease {
	s := validScope()
	acct := tAccount
	return CapabilityLease{ID: NewV7(), OwnerID: tOwner, RunID: NewV7(), CapabilityID: tCapA, AccountID: &acct,
		Version: 1, Scope: s, Fence: Fence{RestoreEpoch: 1, HaltGeneration: 2}, IssuedAt: tNow, ExpiresAt: tNow.Add(5 * time.Minute)}
}

func TestCapabilityLease(t *testing.T) {
	l := validLease()
	cur := Fence{RestoreEpoch: 1, HaltGeneration: 2}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	if !l.ActiveAt(tNow.Add(time.Minute), cur) {
		t.Fatal("lease not active")
	}
	if l.ActiveAt(tNow.Add(5*time.Minute), cur) || l.ActiveAt(tNow.Add(-time.Second), cur) {
		t.Error("lease active outside window")
	}
	if l.ActiveAt(tNow.Add(time.Minute), Fence{RestoreEpoch: 1, HaltGeneration: 3}) {
		t.Error("lease active with stale fence")
	}
	rv := tNow
	l2 := l
	l2.RevokedAt = &rv
	if l2.ActiveAt(tNow.Add(time.Minute), cur) {
		t.Error("revoked lease active")
	}
	for i, m := range []func(*CapabilityLease){
		func(l *CapabilityLease) { l.ID = UUID{} },
		func(l *CapabilityLease) { l.Version = 0 },
		func(l *CapabilityLease) { l.OwnerID = tOther },
		func(l *CapabilityLease) { l.CapabilityID = NewV4() },
		func(l *CapabilityLease) { l.AccountID = nil },
		func(l *CapabilityLease) { o := NewV4(); l.AccountID = &o },
		func(l *CapabilityLease) { l.ExpiresAt = l.IssuedAt },
		func(l *CapabilityLease) { l.ExpiresAt = l.Scope.Deadline.Add(time.Second) },
		func(l *CapabilityLease) { l.Fence.HaltGeneration = -1 },
		func(l *CapabilityLease) { l.Scope.CapabilityIDs = nil },
	} {
		c := validLease()
		m(&c)
		if c.Validate() == nil {
			t.Errorf("lease mutation %d validated", i)
		}
	}
}

func TestErrorContract(t *testing.T) {
	want := map[ErrorCode]int{
		CodeInvalid: 400, CodeUnauthenticated: 401, CodeForbidden: 403, CodeNotFound: 404,
		CodeConflict: 409, CodeExpired: 410, CodeHalted: 423, CodeBudgetExceeded: 429,
		CodeRetryable: 503, CodeUnavailable: 503,
	}
	if len(want) != len(AllErrorCodes()) {
		t.Fatal("error code set changed")
	}
	for c, s := range want {
		if c.HTTPStatus() != s || NewError(c, "x").HTTPStatus() != s {
			t.Errorf("%s -> %d, want %d", c, c.HTTPStatus(), s)
		}
	}
	if ErrorCode(OutcomeUnknownEffect).Valid() {
		t.Fatal("UNKNOWN_EFFECT must not be an error code")
	}
	if ErrorCode("BOGUS").HTTPStatus() != http.StatusInternalServerError {
		t.Fatal("unknown code status")
	}
	e := NewError(CodeForbidden, "not permitted").WithCorrelation(NewV7())
	if e.Error() != "FORBIDDEN: not permitted" {
		t.Fatalf("Error() = %q", e.Error())
	}
	if !strings.Contains(e.Error(), e.SafeMessage) || strings.Contains(e.Error(), e.CorrelationID.String()) {
		t.Fatal("Error() exposes more than code and safe message")
	}
	if e.Validate() != nil || NewError(CodeForbidden, "").Validate() == nil {
		t.Fatal("validate")
	}
	if CodeOf(e) != CodeForbidden || CodeOf(http.ErrHandlerTimeout) != CodeUnavailable {
		t.Fatal("CodeOf")
	}
	if NewError(CodeUnavailable, "").Retryable || !NewError(CodeRetryable, "").Retryable {
		t.Fatal("retryable defaults")
	}
}
