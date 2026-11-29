//go:build integration

package integration

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/approvals"
	"github.com/dipjyotimetia/personal-agent-os/internal/approvals/approvalstest"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker/effecttest"
	"github.com/dipjyotimetia/personal-agent-os/internal/capabilities"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// Synthetic WebAuthn relying party of the test deployment (never resolved).
const (
	testRPID   = "pa.mock.example"
	testOrigin = "https://pa.mock.example"
)

// bkEnv is one W0-03 scenario: fresh database (all migrations), synthetic
// owner with a running run, fence open with mutations enabled (supervisor
// CAS), the mock append capability registered/reviewed/enabled/bound by the
// API role, a verified synthetic session and passkey, the independent mock
// effect server, the broker (pa_broker pool) and approvals (pa_api pool).
type bkEnv struct {
	t        *testing.T
	db       *testDB
	own      owner
	ownerID  contracts.UUID
	auth     contracts.AuthContext
	brokerDB *pgxpool.Pool
	apiDB    *pgxpool.Pool
	workerDB *pgxpool.Pool
	manifest capabilities.Manifest
	server   *effecttest.Server
	adapter  *effecttest.Adapter
	broker   *broker.Service
	appr     *approvals.Service
	authn    *approvalstest.Authenticator
	nextStep int32
	now      time.Time // zero = real time
	cfg      broker.Config
}

func poolFor(t *testing.T, d *testDB, role string, max int32) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(d.dsn(role))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "pa"
	cfg.MaxConns = max
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// openFence opens the fence and enables mutations through the supervisor
// role (same CAS path as a supervisor resume; documented test-only use).
func openFence(t *testing.T, d *testDB, mutations bool, bumpHalt int64) {
	t.Helper()
	mustExec(t, d.conn("pa_supervisor"), `UPDATE system_state SET halted = false, mutation_enabled = $1,
		halt_generation = halt_generation + $2, revision = revision + 1, reason_code = 'synthetic_test_fence',
		updated_at = now() WHERE singleton`, mutations, bumpHalt)
}

func haltFence(t *testing.T, d *testDB) {
	t.Helper()
	mustExec(t, d.conn("pa_supervisor"), `UPDATE system_state SET halted = true, mutation_enabled = false,
		halt_generation = halt_generation + 1, revision = revision + 1, reason_code = 'synthetic_test_halt',
		updated_at = now() WHERE singleton`)
}

func ownerAuth(owner, session contracts.UUID) contracts.AuthContext {
	return contracts.AuthContext{
		Principal: contracts.Principal{OwnerID: owner, SubjectID: owner, Role: contracts.RoleOwner, Channel: contracts.ChannelWeb},
		SessionID: session, AuthenticationMethod: contracts.AuthMethodPasskey, AuthTime: time.Now(), UVVerified: true,
	}
}

// seedSession inserts a verified synthetic auth session (API role).
func seedSession(t *testing.T, d *testDB, owner string) contracts.UUID {
	t.Helper()
	s := contracts.NewV7()
	mustExec(t, d.conn("pa_api"), `INSERT INTO auth_sessions (id, owner_id, user_id, token_hash, csrf_binding, auth_method,
		uv_verified, auth_time, expires_at, last_seen_at) VALUES ($1, $2, $2, $3, $4, 'passkey', true, now(), now() + interval '1 hour', now())`,
		s.String(), owner, digest("tok-"+s.String()), digest("csrf-"+s.String()))
	return s
}

func newBkEnv(t *testing.T, opts ...func(*broker.Config)) *bkEnv {
	t.Helper()
	ctx := context.Background()
	d := newDB(t, 0)
	e := &bkEnv{t: t, db: d, own: seedOwner(t, d), nextStep: 1}
	e.ownerID = contracts.MustParseUUID(e.own.ID)
	e.brokerDB = poolFor(t, d, "pa_broker", 16)
	e.apiDB = poolFor(t, d, "pa_api", 8)
	e.workerDB = poolFor(t, d, "pa_worker", 4)
	mustExec(t, d.conn("pa_worker"), `UPDATE runs SET status = 'running', revision = revision + 1 WHERE id = $1`, e.own.Run)
	openFence(t, d, true, 0)
	e.auth = ownerAuth(e.ownerID, seedSession(t, d, e.own.ID))
	e.authn = approvalstest.NewAuthenticator()
	mustExec(t, d.conn("pa_api"), `INSERT INTO passkeys (id, owner_id, user_id, credential_id, public_key, sign_count,
		backup_eligible, backup_state, transports, label) VALUES ($1, $2, $2, $3, $4, 0, false, false, '["internal"]', 'synthetic')`,
		id(), e.own.ID, e.authn.CredentialID, e.authn.Key)
	e.manifest = e.registerCapability(capabilities.MockCatalog()[capabilities.OpMockNotesAppend], true)
	e.server = effecttest.NewServer()
	t.Cleanup(e.server.Close)
	e.adapter = &effecttest.Adapter{Server: e.server, Timeout: 250 * time.Millisecond}
	e.server.Delay = 500 * time.Millisecond
	e.cfg = broker.Config{DB: e.brokerDB, Catalog: capabilities.MockCatalog(), Adapter: e.adapter,
		Credentials: effecttest.Credentials{Server: e.server}, SettleWindow: 50 * time.Millisecond, MaxInconclusive: 3,
		Now: e.clock}
	for _, o := range opts {
		o(&e.cfg)
	}
	var err error
	if e.broker, err = broker.New(e.cfg); err != nil {
		t.Fatal(err)
	}
	if e.appr, err = approvals.New(approvals.Config{API: e.apiDB, RPID: testRPID, Origin: testOrigin,
		Verifier: approvalstest.Verifier{}, Now: e.clock}); err != nil {
		t.Fatal(err)
	}
	_ = ctx
	return e
}

func (e *bkEnv) clock() time.Time {
	if e.now.IsZero() {
		return time.Now()
	}
	return e.now
}

// registerCapability registers, reviews (exact digest), enables and binds
// a definition for the owner's bot, all as the API role.
func (e *bkEnv) registerCapability(def capabilities.Definition, enable bool) capabilities.Manifest {
	e.t.Helper()
	ctx := context.Background()
	m, err := capabilities.Register(ctx, e.apiDB, e.auth, def)
	if err != nil {
		e.t.Fatalf("register: %v", err)
	}
	if err := capabilities.Review(ctx, e.apiDB, e.auth, m.ID, m.Version, m.ManifestDigest, true); err != nil {
		e.t.Fatalf("review: %v", err)
	}
	if enable {
		if err := capabilities.SetEnabled(ctx, e.apiDB, e.auth, m.ID, m.Version, true); err != nil {
			e.t.Fatalf("enable: %v", err)
		}
	}
	scope := contracts.Scope{OwnerID: e.ownerID, ResourceIDs: []string{}, Purpose: "action.dispatch",
		CapabilityIDs: []contracts.UUID{m.ID}, Deadline: time.Now().Add(24 * time.Hour)}
	if err := capabilities.Bind(ctx, e.apiDB, e.auth, contracts.MustParseUUID(e.own.Bot), m.ID, m.Version, scope); err != nil {
		e.t.Fatalf("bind: %v", err)
	}
	return m
}

// newStep creates the next committed-response step of the run (worker
// role, exactly as the runtime's CompleteModelStep leaves it).
func (e *bkEnv) newStep() (contracts.StepKey, contracts.UUID) {
	e.t.Helper()
	w := e.db.conn("pa_worker")
	n := e.nextStep
	e.nextStep++
	content := fmt.Sprintf("synthetic-response-%s-%d", e.own.Run, n)
	d := digest(content)
	mustExec(e.t, w, `INSERT INTO artifact_blobs (digest, size_bytes, storage_key, state) VALUES ($1, $2, $3, 'quarantine')
		ON CONFLICT DO NOTHING`, d, len(content), "sha256/"+hex.EncodeToString(d))
	resp := contracts.NewV7()
	mustExec(e.t, w, `INSERT INTO artifacts (id, owner_id, blob_digest, run_id, media_type, display_name, labels,
		access_scope, state, revision) VALUES ($1, $2, $3, $4, 'application/vnd.pa.model-response+json', 'model-response',
		$5, '{}', 'quarantine', 1)`, resp.String(), e.own.ID, d, e.own.Run,
		`{"integrity":"derived","confidentiality":"personal","residency":"hosted_allowed","source_ids":[],"tainted":false}`)
	if n == 1 {
		mustExec(e.t, w, `UPDATE run_steps SET response_ref = $2 WHERE run_id = $1 AND step_no = 1`, e.own.Run, resp.String())
	} else {
		mustExec(e.t, w, `INSERT INTO run_steps (id, owner_id, run_id, step_no, status, attempt_generation, response_ref)
			VALUES ($1, $2, $3, $4, 'running', 1, $5)`, id(), e.own.ID, e.own.Run, n, resp.String())
	}
	return contracts.StepKey{RunID: contracts.MustParseUUID(e.own.Run), StepNo: n}, resp
}

func (e *bkEnv) target() contracts.Target {
	return capabilities.MockCatalog()[capabilities.OpMockNotesAppend].Targets[0]
}

// proposal returns one raw proposal object.
func (e *bkEnv) proposal(capID contracts.UUID, ordinal int, args string) map[string]any {
	return map[string]any{"capability_id": capID.String(), "ordinal": ordinal, "target": e.target(),
		"args": json.RawMessage(args)}
}

// propose runs ProposeStep on a fresh step with the given raw proposals.
func (e *bkEnv) propose(props ...map[string]any) ([]contracts.UUID, contracts.StepKey) {
	e.t.Helper()
	raw, err := json.Marshal(props)
	if err != nil {
		e.t.Fatal(err)
	}
	key, resp := e.newStep()
	ids, err := e.broker.ProposeStep(context.Background(), key, resp, raw)
	if err != nil {
		e.t.Fatalf("propose: %v", err)
	}
	return ids, key
}

// proposeOne proposes one valid append action and returns its ID.
func (e *bkEnv) proposeOne(note string) contracts.UUID {
	e.t.Helper()
	ids, _ := e.propose(e.proposal(e.manifest.ID, 0, fmt.Sprintf(`{"note":%q}`, note)))
	if len(ids) != 1 {
		e.t.Fatalf("proposal produced %d actions", len(ids))
	}
	return ids[0]
}

func (e *bkEnv) approvalID(action contracts.UUID) contracts.UUID {
	e.t.Helper()
	var s string
	if err := e.db.admin().QueryRow(context.Background(), `SELECT id FROM approvals WHERE action_id = $1
		ORDER BY created_at DESC LIMIT 1`, action.String()).Scan(&s); err != nil {
		e.t.Fatalf("approval of %s: %v", action, err)
	}
	return contracts.MustParseUUID(s)
}

func (e *bkEnv) goodAssertion(opts approvals.ChallengeOptions) *approvals.Assertion {
	return e.authn.Assert(approvalstest.Options{Origin: testOrigin, RPID: testRPID, Challenge: opts.Challenge})
}

// approve runs the full owner approval: challenge + valid assertion.
func (e *bkEnv) approve(action contracts.UUID) approvals.ApprovalReceipt {
	e.t.Helper()
	ctx := context.Background()
	ap := e.approvalID(action)
	opts, err := e.appr.BeginAssertion(ctx, ap, e.auth)
	if err != nil {
		e.t.Fatalf("begin assertion: %v", err)
	}
	rc, err := e.appr.Decide(ctx, e.auth, approvals.Decision{ApprovalID: ap, Allow: true, Assertion: e.goodAssertion(opts)})
	if err != nil {
		e.t.Fatalf("decide: %v", err)
	}
	return rc
}

func (e *bkEnv) row(action contracts.UUID) actionledger.Row {
	e.t.Helper()
	r, err := actionledger.GetTx(context.Background(), e.brokerDB, action)
	if err != nil {
		e.t.Fatalf("get action: %v", err)
	}
	return r
}

func (e *bkEnv) state(action contracts.UUID) actionledger.State { return e.row(action).State }

func (e *bkEnv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.db.admin().QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		e.t.Fatalf("count %q: %v", firstLine(q), err)
	}
	return n
}

func (e *bkEnv) attempts(action contracts.UUID) int {
	return e.count(`SELECT count(*) FROM action_attempts WHERE action_id = $1`, action.String())
}

func (e *bkEnv) effects(action contracts.UUID) int {
	return e.server.EffectsFor(actionledger.IdempotencyKey(action))
}

func wantCode(t *testing.T, err error, code contracts.ErrorCode, what string) {
	t.Helper()
	if err == nil || contracts.CodeOf(err) != code {
		t.Errorf("%s: err = %v, want %s", what, err, code)
	}
}

func digestBytes(d contracts.Digest) []byte { return d[:] }
