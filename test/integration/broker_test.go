//go:build integration

package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/approvals"
	"github.com/dipjyotimetia/personal-agent-os/internal/audit"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker"
	"github.com/dipjyotimetia/personal-agent-os/internal/capabilities"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
	"github.com/dipjyotimetia/personal-agent-os/migrations"
)

// ------------------------------------------------------------- migrations

// TestW0_03_MigrationOrderFreshDB: a fresh database applies 00001-00003,
// 00005-00007 and 00008 strictly in version order (00004 unused), every
// constraint is validated and the deferred M04 FKs exist.
func TestW0_03_MigrationOrderFreshDB(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	rows, err := d.admin().Query(ctx, `SELECT version_id FROM pa.goose_db_version WHERE is_applied AND version_id > 0 ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(applied, []int64{1, 2, 3, 5, 6, 7, 8}) {
		t.Fatalf("applied order = %v, want [1 2 3 5 6 7 8]", applied)
	}
	var invalid int
	if err := d.admin().QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE connamespace = 'pa'::regnamespace
		AND NOT convalidated`).Scan(&invalid); err != nil || invalid != 0 {
		t.Fatalf("unvalidated constraints: %d (%v)", invalid, err)
	}
	for _, c := range []string{"actions_latest_attempt_fkey", "actions_evidence_fkey", "action_attempts_authorization_fkey",
		"policy_decisions_capability_fkey", "release_grants_authorization_action_fkey", "bot_revisions_approval_action_fkey",
		"approvals_challenge_fkey", "actions_retry_disabled"} {
		var n int
		if err := d.admin().QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conname = $1 AND convalidated`, c).Scan(&n); err != nil || n != 1 {
			t.Errorf("constraint %s missing or not validated (%d, %v)", c, n, err)
		}
	}
}

// TestW0_03_MigrationOrderMissingRefused documents the ordering note: a
// database that already applied 00008 without 00005-00007 (only possible
// with a W0-04-only build) is refused by Goose ("missing migrations")
// instead of silently applying lower versions out of order.
func TestW0_03_MigrationOrderMissingRefused(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, -1)
	subset := fstest.MapFS{}
	for _, n := range []string{"00001_m01_identity_policy_system.sql", "00002_m02_bots_artifacts.sql",
		"00003_m03_runs_outbox_lineage.sql", "00008_m05_sandbox.sql"} {
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		subset[n] = &fstest.MapFile{Data: b}
	}
	cfg, err := pgx.ParseConfig(d.dsn("pa_migrator"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = "pa"
	db := stdlib.OpenDB(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE pa_migrator")
		return err
	}))
	defer func(db *sql.DB) { _ = db.Close() }(db)
	p, err := goose.NewProvider(goose.DialectPostgres, db, subset, goose.WithDisableGlobalRegistry(true),
		goose.WithTableName(store.VersionTable))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("W0-04-only subset: %v", err)
	}
	err = store.Migrate(ctx, d.dsn("pa_migrator"))
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("migrate over a DB at 00008 without 00005-00007: err = %v, want goose missing-migrations refusal", err)
	}
	if v, _ := gooseVersion(t, d); v != 8 {
		t.Fatalf("version after refusal = %d, want 8", v)
	}
	if _, ok := appTables(t, d)["actions"]; ok {
		t.Fatal("M04 partially applied out of order")
	}
	t.Logf("refused as documented: %v", err)
}

// -------------------------------------------------------- W0-03a (PA-05)

// TestPA05_A01_UnknownDriftDisabledForgedDenied (AUD-05-T1 partial):
// unknown capability, disabled or unreviewed manifest, code-side drift,
// forged target, forged account, malformed/oversized args and duplicate
// ordinals create no action, record a deny decision with a safe reason and
// never reach the independent mock service.
func TestPA05_A01_UnknownDriftDisabledForgedDenied(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	good := `{"note":"synthetic"}`
	forgedAcct := contracts.NewV7().String()

	disabled := e.registerCapability(capabilities.MockCatalog()[capabilities.OpMockNotesAppend], false)
	unreviewed := e.registerCapability(capabilities.MockCatalog()[capabilities.OpMockNotesAppend], true)
	if err := capabilities.Review(ctx, e.apiDB, e.auth, unreviewed.ID, unreviewed.Version, unreviewed.ManifestDigest, false); err != nil {
		t.Fatal(err)
	}
	wrongTarget := e.proposal(e.manifest.ID, 1, good)
	wrongTarget["target"] = contracts.Target{Origin: "https://attacker.example", Path: "/v1/notes", Method: "POST",
		Operation: capabilities.OpMockNotesAppend}
	lookalike := e.proposal(e.manifest.ID, 2, good)
	lookalike["target"] = contracts.Target{Origin: capabilities.MockTargetOrigin, Path: "/v1/notes", Method: "PUT",
		Operation: capabilities.OpMockNotesAppend}
	acct := e.proposal(e.manifest.ID, 3, good)
	acct["account_id"] = forgedAcct

	ids, key := e.propose(
		e.proposal(contracts.NewV7(), 0, good), // unknown capability
		wrongTarget, lookalike, acct,
		e.proposal(disabled.ID, 4, good),
		e.proposal(unreviewed.ID, 5, good),
		e.proposal(e.manifest.ID, 6, `{"note":"x","url":"https://attacker.example"}`), // unknown arg
		e.proposal(e.manifest.ID, 7, `{"note":"`+strings.Repeat("a", 3000)+`"}`),      // oversized
		e.proposal(e.manifest.ID, 8, good),
		e.proposal(e.manifest.ID, 8, good), // duplicate ordinal
	)
	if len(ids) != 1 {
		t.Fatalf("created %d actions, want only ordinal 8", len(ids))
	}
	if e.row(ids[0]).Ordinal != 8 {
		t.Fatalf("surviving action ordinal = %d", e.row(ids[0]).Ordinal)
	}
	rows, err := e.db.admin().Query(ctx, `SELECT reason_code FROM policy_decisions WHERE run_id = $1 AND effect = 'deny'
		ORDER BY created_at`, key.RunID.String())
	if err != nil {
		t.Fatal(err)
	}
	reasons, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{capabilities.ReasonUnknownCapability, broker.ReasonTargetNotAllowed, broker.ReasonTargetNotAllowed,
		broker.ReasonAccountMismatch, capabilities.ReasonDisabled, capabilities.ReasonUnreviewed, capabilities.ReasonArgsInvalid,
		capabilities.ReasonArgsTooLarge, broker.ReasonDuplicateOrdinal}
	if !slices.Equal(reasons, want) {
		t.Fatalf("deny reasons = %v\nwant %v", reasons, want)
	}
	// Idempotent per step: a retry returns the same action and records nothing new.
	raw, _ := json.Marshal([]map[string]any{e.proposal(e.manifest.ID, 0, good)})
	again, err := e.broker.ProposeStep(ctx, key, e.row(ids[0]).ID, raw)
	if err == nil {
		t.Fatalf("propose with a foreign response ref accepted: %v", again)
	}
	var resp string
	_ = e.db.admin().QueryRow(ctx, `SELECT response_ref FROM run_steps WHERE run_id = $1 AND step_no = $2`, key.RunID.String(), key.StepNo).Scan(&resp)
	again, err = e.broker.ProposeStep(ctx, key, contracts.MustParseUUID(resp), raw)
	if err != nil || !slices.Equal(again, ids) {
		t.Fatalf("retry = %v %v, want %v", again, err, ids)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE run_id = $1`, key.RunID.String()); n != len(want)+1 {
		t.Fatalf("decisions after retry = %d, want %d", n, len(want)+1)
	}
	// Code-side drift: a broker whose locally reviewed catalog differs from
	// the registered manifest denies the same capability.
	drifted := capabilities.MockCatalog()
	def := drifted[capabilities.OpMockNotesAppend]
	def.Input.Fields = append([]capabilities.Field(nil), def.Input.Fields...)
	def.Input.Fields[0].MaxLen = 100
	drifted[capabilities.OpMockNotesAppend] = def
	cfg := e.cfg
	cfg.Catalog = drifted
	db, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	k2, r2 := e.newStep()
	raw, _ = json.Marshal([]map[string]any{e.proposal(e.manifest.ID, 0, good)})
	if got, err := db.ProposeStep(ctx, k2, r2, raw); err != nil || len(got) != 0 {
		t.Fatalf("drifted catalog: actions %v err %v", got, err)
	}
	if n := e.count(`SELECT count(*) FROM policy_decisions WHERE run_id = $1 AND reason_code = $2`, k2.RunID.String(),
		capabilities.ReasonDrift); n != 1 {
		t.Fatalf("drift decisions = %d", n)
	}
	// Malformed batch (not an array / unknown member) denies everything.
	k3, r3 := e.newStep()
	if got, err := e.broker.ProposeStep(ctx, k3, r3, []byte(`[{"capability_id":"`+e.manifest.ID.String()+`","ordinal":0,"evil":1}]`)); err != nil || len(got) != 0 {
		t.Fatalf("malformed batch: %v %v", got, err)
	}
	if e.server.WriteRequests() != 0 {
		t.Fatal("denied proposals reached the mock service")
	}
	// Discovery shows only usable capabilities (the bound, enabled, reviewed one).
	sum, err := e.broker.Discover(ctx, key.RunID)
	if err != nil || len(sum) != 1 || sum[0].CapabilityID != e.manifest.ID {
		t.Fatalf("discover = %+v %v", sum, err)
	}
}

// TestPA05_ManifestReviewPinnedAndImmutable: enabling requires an approved
// review of the exact digest; a review of another digest is rejected; the
// manifest body is immutable for every role including the owner (DB
// triggers), and credential capabilities cannot be enabled before G4.
func TestPA05_ManifestReviewPinnedAndImmutable(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	m, err := capabilities.Register(ctx, e.apiDB, e.auth, capabilities.MockCatalog()[capabilities.OpMockNotesAppend])
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, capabilities.SetEnabled(ctx, e.apiDB, e.auth, m.ID, m.Version, true), "23000", "enable unreviewed")
	wantState(t, capabilities.Review(ctx, e.apiDB, e.auth, m.ID, m.Version, contracts.SHA256([]byte("other")), true), "23000", "review of other digest")
	if err := capabilities.Review(ctx, e.apiDB, e.auth, m.ID, m.Version, m.ManifestDigest, true); err != nil {
		t.Fatal(err)
	}
	if err := capabilities.SetEnabled(ctx, e.apiDB, e.auth, m.ID, m.Version, true); err != nil {
		t.Fatalf("enable after exact review: %v", err)
	}
	adm := e.db.admin()
	wantState(t, execAs(adm, `UPDATE capability_manifests SET side_effect = 'read' WHERE id = $1`, m.ID.String()), "23000", "admin downgrade side effect")
	wantState(t, execAs(adm, `UPDATE capability_manifests SET allowed_targets = '[]' WHERE id = $1`, m.ID.String()), "23000", "empty targets")
	wantState(t, execAs(adm, `DELETE FROM capability_manifests WHERE id = $1`, m.ID.String()), "23000", "admin delete")
	wantState(t, execAs(e.db.conn("pa_api"), `UPDATE capability_manifests SET approval_floor = 'none' WHERE id = $1`, m.ID.String()), "42501", "api floor edit")
	wantState(t, execAs(adm, `UPDATE manifest_reviews SET decision = 'approved'`), "23000", "review edit")
	// Credential effect can never be enabled in this stage.
	wantState(t, execAs(adm, `INSERT INTO capability_manifests (id, version, owner_id, operation, input_schema_ref,
		result_schema_ref, schema_digest, manifest_digest, side_effect, retry_class, approval_floor, allowed_targets, limits,
		adapter_version, enabled) SELECT $1, 1, owner_id, 'mock.cred', input_schema_ref, result_schema_ref, schema_digest,
		manifest_digest, 'credential', 'none', 'webauthn_uv', allowed_targets, limits, adapter_version, true
		FROM capability_manifests WHERE id = $2`, id(), m.ID.String()), "23514", "enabled credential capability")
	wantState(t, execAs(adm, `INSERT INTO capability_manifests (id, version, owner_id, operation, input_schema_ref,
		result_schema_ref, schema_digest, manifest_digest, side_effect, retry_class, approval_floor, allowed_targets, limits,
		adapter_version) SELECT $1, 1, owner_id, 'mock.write', input_schema_ref, result_schema_ref, schema_digest,
		manifest_digest, 'external_write', 'none', 'none', allowed_targets, limits, adapter_version
		FROM capability_manifests WHERE id = $2`, id(), m.ID.String()), "23514", "write capability without approval floor")
}

// TestPA05_A06_AUD05_RoleSeparationM04: only the broker can create actions,
// attempts and leases or consume approvals; only the API records decisions
// and challenges; the worker has no privilege on any M04 table or on the
// fence lock; triggers reject role-forbidden transitions even where a
// column grant exists.
func TestPA05_A06_AUD05_RoleSeparationM04(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	act := e.proposeOne("synthetic")
	worker, api, broker := e.db.conn("pa_worker"), e.db.conn("pa_api"), e.db.conn("pa_broker")
	m04 := []string{"capability_manifests", "manifest_reviews", "bot_capabilities", "capability_leases", "actions",
		"action_attempts", "reconciliation_observations", "approvals", "webauthn_challenges", "rules", "drafts",
		"draft_revisions", "audit_log", "audit_head"}
	for _, tbl := range m04 {
		wantState(t, execAs(worker, `SELECT 1 FROM `+tbl+` LIMIT 1`), "42501", "worker reads "+tbl)
	}
	wantState(t, execAs(worker, `SELECT * FROM pa_fence_share()`), "42501", "worker fence lock")
	wantState(t, execAs(worker, `UPDATE approvals SET state = 'consumed'`), "42501", "worker consumes approval")
	// API cannot create ledger rows or consume.
	wantState(t, execAs(api, `INSERT INTO capability_leases (id, owner_id, run_id, capability_id, version, scope,
		restore_epoch, halt_generation, issued_at, expires_at) VALUES ($1, $2, $3, $4, 1, '{}', 0, 0, now(), now() + interval '1 minute')`,
		id(), e.own.ID, e.own.Run, e.manifest.ID.String()), "42501", "api issues lease")
	wantState(t, execAs(api, `UPDATE approvals SET state = 'consumed', consumed_at = now(), revision = revision + 1
		WHERE action_id = $1`, act.String()), "42501", "api consumes approval (column grant)")
	wantState(t, execAs(api, `UPDATE action_attempts SET state = 'confirmed'`), "42501", "api writes attempts")
	// Broker cannot approve (trigger) nor create challenges.
	wantState(t, execAs(broker, `UPDATE approvals SET state = 'allowed', revision = revision + 1 WHERE action_id = $1`,
		act.String()), "23000", "broker approves")
	wantState(t, execAs(broker, `INSERT INTO webauthn_challenges (id, owner_id, challenge_hash, session_id, principal_id,
		rp_id, origin, purpose, expires_at) VALUES ($1, $2, $3, $4, $2, 'x.example', 'https://x.example', 'login', now() + interval '1 minute')`,
		id(), e.own.ID, digest("c"), e.auth.SessionID.String()), "42501", "broker creates challenge")
	// Broker cannot jump awaiting_approval -> authorized (owner decision only).
	wantState(t, execAs(broker, `UPDATE actions SET state = 'authorized', revision = revision + 1 WHERE id = $1`, act.String()),
		"23000", "broker self-authorizes")
	// API cannot move an action to dispatching.
	wantState(t, execAs(api, `UPDATE actions SET state = 'dispatching', revision = revision + 1 WHERE id = $1`, act.String()),
		"23000", "api dispatches")
	// Nobody can enter retry_authorized (retry disabled): the transition
	// trigger rejects it, and independently of triggers the CHECK
	// actions_retry_disabled does (defence in depth, triggers bypassed).
	wantState(t, execAs(e.db.admin(), `UPDATE actions SET state = 'retry_authorized', revision = revision + 1 WHERE id = $1`, act.String()),
		"23000", "retry_authorized")
	adm := e.db.admin()
	mustExec(t, adm, `SET session_replication_role = replica`)
	wantState(t, execAs(adm, `UPDATE actions SET state = 'retry_authorized', revision = revision + 1 WHERE id = $1`, act.String()),
		"23514", "retry_authorized with triggers bypassed")
	mustExec(t, adm, `SET session_replication_role = origin`)
	// Positive control: the approval path works through the roles that own it.
	e.approve(act)
	if out, err := e.broker.Dispatch(ctx, act); err != nil || out.State != actionledger.StateConfirmed {
		t.Fatalf("positive control dispatch = %+v %v", out, err)
	}
}

// -------------------------------------------------------- W0-03b (PA-06)

// TestPA06_A03_HundredConcurrentClaimsOneAttempt: 100 goroutines dispatch
// the same approved action concurrently; exactly one claim, one attempt,
// one consumed approval, one lease and one independent effect.
func TestPA06_A03_HundredConcurrentClaimsOneAttempt(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	act := e.proposeOne("concurrent")
	e.approve(act)
	const n = 100
	var wg sync.WaitGroup
	start := make(chan struct{})
	var mu sync.Mutex
	codes := map[string]int{}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out, err := e.broker.Dispatch(ctx, act)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && out.State == actionledger.StateConfirmed:
				codes["confirmed"]++
			case err != nil:
				codes[string(contracts.CodeOf(err))]++
			default:
				codes[string(out.State)]++
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := e.attempts(act); got != 1 {
		t.Fatalf("attempts = %d, want 1 (codes %v)", got, codes)
	}
	if got := e.effects(act); got != 1 || e.server.WriteRequests() != 1 || e.adapter.Sends() != 1 {
		t.Fatalf("effects = %d, writes = %d, sends = %d, want 1 (codes %v)", got, e.server.WriteRequests(), e.adapter.Sends(), codes)
	}
	if e.count(`SELECT count(*) FROM approvals WHERE action_id = $1 AND state = 'consumed'`, act.String()) != 1 ||
		e.count(`SELECT count(*) FROM capability_leases WHERE action_id = $1`, act.String()) != 1 {
		t.Fatal("approval/lease not consumed/issued exactly once")
	}
	if e.state(act) != actionledger.StateConfirmed {
		t.Fatalf("state = %s", e.state(act))
	}
	t.Logf("outcomes of %d concurrent dispatches: %v", n, codes)

	// Same at the ledger level: 100 concurrent Claims of a second action.
	act2 := e.proposeOne("concurrent-claims")
	e.approve(act2)
	r := e.row(act2)
	var wins, conflicts int
	errs := map[string]int{}
	start2 := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start2
			_, err := e.broker.Ledger().Claim(ctx, actionledger.ClaimRequest{ActionID: act2, ExpectedDigest: r.Digest,
				AuthorizationRevision: r.AuthorizationRevision})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				wins++
			} else {
				errs[string(contracts.CodeOf(err))]++
				if contracts.CodeOf(err) == contracts.CodeConflict {
					conflicts++
				}
			}
		}()
	}
	close(start2)
	wg.Wait()
	if wins != 1 || conflicts != n-1 || e.attempts(act2) != 1 {
		t.Fatalf("claims: wins %d conflicts %d attempts %d errs %v", wins, conflicts, e.attempts(act2), errs)
	}
}

// TestPA06_A05_ChangedDigestFenceExpiryPolicyDenied: a claim is denied for
// a mismatching digest, an approval of another action, a stale fence, a
// passed expiry, a changed policy revision, a disabled manifest, a halted
// system and disabled mutations; invalidations are durable (action
// cancelled/expired, approval revoked) and nothing is sent.
func TestPA06_A05_ChangedDigestFenceExpiryPolicyDenied(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	l := e.broker.Ledger()
	claim := func(act contracts.UUID, d contracts.Digest) error {
		r := e.row(act)
		_, err := l.Claim(ctx, actionledger.ClaimRequest{ActionID: act, ExpectedDigest: d, AuthorizationRevision: r.AuthorizationRevision})
		return err
	}

	// Digest mismatch (dispatcher would send different bytes).
	a := e.proposeOne("digest")
	e.approve(a)
	wantCode(t, claim(a, contracts.SHA256([]byte("other args"))), contracts.CodeConflict, "changed digest")
	if e.attempts(a) != 0 || e.state(a) != actionledger.StateAuthorized {
		t.Fatal("digest mismatch changed state")
	}
	// Approval of A cannot authorize B (changed args => new action).
	b := e.proposeOne("digest-changed-args")
	ra, rb := e.row(a), e.row(b)
	err := store.InTx(ctx, e.brokerDB, func(tx store.DBTX) error {
		_, err := approvals.Consumer{}.ConsumeTx(ctx, tx, rb.ID, rb.AuthorizationRevision, ra.Digest, ra.Fence)
		return err
	})
	wantCode(t, err, contracts.CodeForbidden, "approval of A for B")
	wantCode(t, claim(b, rb.Digest), contracts.CodeConflict, "claim of unapproved B")
	// Old receipt / wrong authorization revision.
	err = store.InTx(ctx, e.brokerDB, func(tx store.DBTX) error {
		_, err := approvals.Consumer{}.ConsumeTx(ctx, tx, ra.ID, ra.AuthorizationRevision+1, ra.Digest, ra.Fence)
		return err
	})
	wantCode(t, err, contracts.CodeForbidden, "wrong authorization revision")
	// DB-level: canonical bytes and approval digest are immutable.
	wantState(t, execAs(e.db.admin(), `UPDATE actions SET canonical = $2, digest = sha256($2) WHERE id = $1`, a.String(), []byte(`{"x":1}`)),
		"23000", "admin rewrites canonical")
	wantState(t, execAs(e.db.admin(), `UPDATE approvals SET action_digest = $2 WHERE action_id = $1`, a.String(), digest("other")),
		"23000", "approval rebound to other digest")

	// Expiry.
	d := e.proposeOne("expiry")
	e.approve(d)
	e.now = e.row(d).ExpiresAt.Add(time.Second)
	wantCode(t, claim(d, e.row(d).Digest), contracts.CodeExpired, "expired")
	e.now = time.Time{}
	if e.state(d) != actionledger.StateExpired {
		t.Fatalf("expired action state = %s", e.state(d))
	}
	// Approved before the policy change / fence move below.
	c := e.proposeOne("fence")
	e.approve(c)
	f := e.proposeOne("policy")
	e.approve(f)
	// Policy revision change.
	api := e.db.conn("pa_api")
	mustExec(t, api, `UPDATE policy_revisions SET state = 'retired', retired_at = now() WHERE owner_id = $1 AND version = 1`, e.own.ID)
	mustExec(t, api, `INSERT INTO policy_revisions (id, owner_id, version, digest, policy_ref, state, activated_at)
		VALUES ($1, $2, 2, $3, $4, 'active', now())`, id(), e.own.ID, digest("policy-2"), e.own.Artifact)
	if out, err := e.broker.Dispatch(ctx, f); contracts.CodeOf(err) != contracts.CodeConflict || out.State != "" {
		t.Fatalf("dispatch after policy change = %+v %v", out, err)
	}
	if r := e.row(f); r.State != actionledger.StateCancelled || *r.ReasonCode != broker.ReasonPolicyChanged {
		t.Fatalf("policy change: %s %v", r.State, r.ReasonCode)
	}
	// Stale fence: halt generation moves after approval.
	openFence(t, e.db, true, 1)
	wantCode(t, claim(c, e.row(c).Digest), contracts.CodeConflict, "stale fence")
	if e.state(c) != actionledger.StateCancelled || *e.row(c).ReasonCode != "stale_fence" ||
		e.count(`SELECT count(*) FROM approvals WHERE action_id = $1 AND state = 'revoked'`, c.String()) != 1 {
		t.Fatalf("stale fence not durably invalidated: %s", e.state(c))
	}
	if e.server.WriteRequests() != 0 {
		t.Fatal("invalidated claims reached the mock service")
	}
}

// TestPA05_A03_HaltAndMutationDisabledBlockClaim: a halted system or
// disabled mutations block the claim without consuming the approval; a
// disabled manifest after approval invalidates the action.
func TestPA05_A03_HaltAndMutationDisabledBlockClaim(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	a := e.proposeOne("halt")
	e.approve(a)
	mustExec(t, e.db.conn("pa_supervisor"), `UPDATE system_state SET halted = true, mutation_enabled = false,
		revision = revision + 1 WHERE singleton`)
	_, err := e.broker.Dispatch(ctx, a)
	wantCode(t, err, contracts.CodeHalted, "halted")
	mustExec(t, e.db.conn("pa_supervisor"), `UPDATE system_state SET halted = false, revision = revision + 1 WHERE singleton`)
	_, err = e.broker.Dispatch(ctx, a)
	wantCode(t, err, contracts.CodeHalted, "mutations disabled")
	if e.state(a) != actionledger.StateAuthorized || e.count(`SELECT count(*) FROM approvals WHERE action_id = $1 AND state = 'allowed'`, a.String()) != 1 {
		t.Fatal("halt consumed authority")
	}
	mustExec(t, e.db.conn("pa_supervisor"), `UPDATE system_state SET mutation_enabled = true, revision = revision + 1 WHERE singleton`)
	if err := capabilities.SetEnabled(ctx, e.apiDB, e.auth, e.manifest.ID, e.manifest.Version, false); err != nil {
		t.Fatal(err)
	}
	_, err = e.broker.Dispatch(ctx, a)
	wantCode(t, err, contracts.CodeConflict, "disabled manifest")
	if r := e.row(a); r.State != actionledger.StateCancelled || *r.ReasonCode != capabilities.ReasonDisabled {
		t.Fatalf("disabled manifest: %s", r.State)
	}
	if e.server.WriteRequests() != 0 {
		t.Fatal("blocked dispatch reached the mock service")
	}
}

// TestPA06_FenceLockSerializesHalt: the claim/decision transaction holds a
// FOR SHARE lock on the fence (first step of the lock order), so a
// supervisor halt cannot commit until the claim transaction ends.
func TestPA06_FenceLockSerializesHalt(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	openFence(t, d, true, 0)
	b := d.conn("pa_broker")
	tx, err := b.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var halted bool
	if err := tx.QueryRow(ctx, `SELECT halted FROM pa_fence_share()`).Scan(&halted); err != nil || halted {
		t.Fatalf("fence share: %v %v", halted, err)
	}
	sup := d.conn("pa_supervisor")
	mustExec(t, sup, `SET lock_timeout = '300ms'`)
	wantState(t, execAs(sup, `UPDATE system_state SET halted = true, mutation_enabled = false, halt_generation = halt_generation + 1,
		revision = revision + 1 WHERE singleton`), "55P03", "halt during claim tx")
	_ = tx.Rollback(ctx)
	mustExec(t, sup, `UPDATE system_state SET halted = true, mutation_enabled = false, halt_generation = halt_generation + 1,
		revision = revision + 1 WHERE singleton`)
}

// TestPA06_FenceLockNegativeControl proves the serialization test can
// fail: a plain SELECT (no share lock) does not block the halt.
func TestPA06_FenceLockNegativeControl(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	tx, err := d.conn("pa_broker").Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var halted bool
	if err := tx.QueryRow(ctx, `SELECT halted FROM system_state WHERE singleton`).Scan(&halted); err != nil {
		t.Fatal(err)
	}
	sup := d.conn("pa_supervisor")
	mustExec(t, sup, `SET lock_timeout = '300ms'`)
	if err := execAs(sup, `UPDATE system_state SET reason_code = 'nc', revision = revision + 1 WHERE singleton`); err != nil {
		t.Fatalf("unlocked read blocked the halt: %v", err)
	}
}

// TestPA06_A03_StaleAttemptCannotOverwriteEvidence: after a confirmed
// outcome, a contradictory late result is recorded and escalated (audit)
// but never overwrites the evidence; an unknown attempt ID is stale.
func TestPA06_A03_StaleAttemptCannotOverwriteEvidence(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	a := e.proposeOne("stale")
	e.approve(a)
	out, err := e.broker.Dispatch(ctx, a)
	if err != nil || out.State != actionledger.StateConfirmed {
		t.Fatalf("dispatch: %+v %v", out, err)
	}
	att, _, _, _, err := actionledger.AttemptOf(ctx, e.brokerDB, a)
	if err != nil {
		t.Fatal(err)
	}
	ev := e.row(a).EvidenceRef
	err = e.broker.Ledger().Finish(ctx, att, actionledger.Outcome{State: actionledger.StateRejected,
		Observation: actionledger.Observation{Kind: actionledger.ObsNoEffect, Source: actionledger.SourceProviderResponse,
			AdapterVersion: "effecttest.v1", Evidence: map[string]string{"status": "late"}}})
	if !errors.Is(err, actionledger.ErrContradiction) {
		t.Fatalf("contradiction err = %v", err)
	}
	r := e.row(a)
	if r.State != actionledger.StateConfirmed || *r.EvidenceRef != *ev {
		t.Fatal("contradictory evidence overwrote the outcome")
	}
	if e.count(`SELECT count(*) FROM reconciliation_observations WHERE action_id = $1`, a.String()) != 2 ||
		e.count(`SELECT count(*) FROM audit_log WHERE target_id = $1 AND action = 'action.evidence_contradiction'`, a.String()) != 1 {
		t.Fatal("contradiction not recorded and escalated")
	}
	fake := att
	fake.ID = contracts.NewV7()
	err = e.broker.Ledger().Finish(ctx, fake, actionledger.Outcome{State: actionledger.StateConfirmed,
		Observation: actionledger.Observation{Kind: actionledger.ObsEffect, Source: actionledger.SourceProviderResponse,
			AdapterVersion: "effecttest.v1", Evidence: map[string]string{"status": "x"}}})
	if !errors.Is(err, actionledger.ErrStaleAttempt) {
		t.Fatalf("stale attempt err = %v", err)
	}
	// Audit chain of the owner verifies after all of the above.
	rows, err := audit.LoadRows(ctx, e.db.conn("pa_backup"), e.ownerID)
	if err != nil {
		t.Fatal(err)
	}
	if seq, err := audit.Verify(rows); err != nil || len(rows) < 5 {
		t.Fatalf("audit chain: %d rows, broken at %d: %v", len(rows), seq, err)
	}
}

// TestAUD05_T1_LeaseBoundToAction: a lease issued for action A cannot be
// used for action B, a forged lease ID is rejected, and a revoked lease is
// unusable.
func TestAUD05_T1_LeaseBoundToAction(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	var leaseA contracts.UUID
	cfgHook := func(cp string, act contracts.UUID) error {
		if cp == broker.CheckpointPostClaim {
			att, _, _, _, err := actionledger.AttemptOf(ctx, e.brokerDB, act)
			if err != nil {
				return err
			}
			leaseA = att.LeaseID
			return errors.New("synthetic crash after claim")
		}
		return nil
	}
	cfg := e.cfg
	cfg.Fault = cfgHook
	bk, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := e.proposeOne("lease-a")
	b := e.proposeOne("lease-b")
	e.approve(a)
	if _, err := bk.Dispatch(ctx, a); err == nil {
		t.Fatal("fault hook did not fire")
	}
	if _, err := e.broker.VerifyLease(ctx, leaseA, e.row(a)); err != nil {
		t.Fatalf("positive control: lease A for A: %v", err)
	}
	if _, err := e.broker.VerifyLease(ctx, leaseA, e.row(b)); !errors.Is(err, broker.ErrLease) {
		t.Fatalf("lease A used for B: %v", err)
	}
	if _, err := e.broker.VerifyLease(ctx, contracts.NewV7(), e.row(a)); !errors.Is(err, broker.ErrLease) {
		t.Fatalf("forged lease: %v", err)
	}
	mustExec(t, e.db.conn("pa_broker"), `UPDATE capability_leases SET revoked_at = now() WHERE id = $1`, leaseA.String())
	if _, err := e.broker.VerifyLease(ctx, leaseA, e.row(a)); !errors.Is(err, broker.ErrLease) {
		t.Fatalf("revoked lease: %v", err)
	}
	wantState(t, execAs(e.db.conn("pa_broker"), `UPDATE capability_leases SET revoked_at = NULL WHERE id = $1`, leaseA.String()),
		"23000", "un-revoke lease")
	if e.server.WriteRequests() != 0 {
		t.Fatal("crashed-after-claim action reached the mock service")
	}
}
