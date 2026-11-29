//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/approvals"
	"github.com/dipjyotimetia/personal-agent-os/internal/approvals/approvalstest"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker/effecttest"
	"github.com/dipjyotimetia/personal-agent-os/internal/capabilities"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/runtime"
)

// staticProposals is the synthetic ProposalSource: for every step it
// returns the same untrusted proposal batch (what a model response would
// contain; the blob store that would hold it is a later slice).
type staticProposals struct{ raw []byte }

func (s staticProposals) Proposals(context.Context, contracts.StepKey, contracts.UUID) ([]byte, error) {
	return s.raw, nil
}

// TestPA02_PA07_A05_RuntimeWakeupReadsRealLedger wires the real broker
// ActionPort into the W0-02 runtime on a real Temporal server: the model
// step's proposal becomes a canonical action awaiting exact approval, the
// run parks in waiting_approval, the owner decides through the approvals
// service (WebAuthn-shaped synthetic assertion), the ID-only outbox wakeup
// is relayed by the PA-02 dispatcher as the approval-wakeup signal, the
// workflow re-reads the decision from the ledger and completes; the broker
// then dispatches the single attempt to the independent mock service.
func TestPA02_PA07_A05_RuntimeWakeupReadsRealLedger(t *testing.T) {
	ctx := context.Background()
	e := newRTEnv(t)
	owner := contracts.MustParseUUID(e.own.ID)
	auth := ownerAuth(owner, seedSession(t, e.db, e.own.ID))
	m, err := capabilities.Register(ctx, e.api, auth, capabilities.MockCatalog()[capabilities.OpMockNotesAppend])
	if err != nil {
		t.Fatal(err)
	}
	if err := capabilities.Review(ctx, e.api, auth, m.ID, m.Version, m.ManifestDigest, true); err != nil {
		t.Fatal(err)
	}
	if err := capabilities.SetEnabled(ctx, e.api, auth, m.ID, m.Version, true); err != nil {
		t.Fatal(err)
	}
	if err := capabilities.Bind(ctx, e.api, auth, contracts.MustParseUUID(e.own.Bot), m.ID, m.Version, contracts.Scope{
		OwnerID: owner, ResourceIDs: []string{}, Purpose: "action.dispatch", CapabilityIDs: []contracts.UUID{m.ID},
		Deadline: time.Now().Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	authn := approvalstest.NewAuthenticator()
	mustExec(t, e.db.conn("pa_api"), `INSERT INTO passkeys (id, owner_id, user_id, credential_id, public_key, sign_count,
		backup_eligible, backup_state, transports, label) VALUES ($1, $2, $2, $3, $4, 0, false, false, '["internal"]', 'synthetic')`,
		id(), e.own.ID, authn.CredentialID, authn.Key)
	srv := effecttest.NewServer()
	t.Cleanup(srv.Close)
	bkPool := e.pool("pa_broker")
	bk, err := broker.New(broker.Config{DB: bkPool, Catalog: capabilities.MockCatalog(), Adapter: &effecttest.Adapter{Server: srv},
		Credentials: effecttest.Credentials{Server: srv}})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := approvals.New(approvals.Config{API: e.api, RPID: testRPID, Origin: testOrigin, Verifier: approvalstest.Verifier{}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal([]map[string]any{{"capability_id": m.ID.String(), "ordinal": 0, "target": m.Targets[0],
		"args": json.RawMessage(`{"note":"synthetic runtime note"}`)}})
	var port runtime.ActionPort = broker.ActionPort{Broker: bk, Proposals: staticProposals{raw: raw}}
	e.port = port

	e.startWorkers(nil)
	run := e.createRun(1)
	d := e.dispatcher("d", e.ts.client)
	e.dispatchUntil(d, "start", e.outboxDelivered(runtime.EventRunStart, run))
	e.waitStatus(run, runtime.StatusWaitingApproval, time.Minute)

	var actS string
	if err := bkPool.QueryRow(ctx, `SELECT id FROM actions WHERE run_id = $1`, run.String()).Scan(&actS); err != nil {
		t.Fatalf("action not persisted by the real ActionPort: %v", err)
	}
	act := contracts.MustParseUUID(actS)
	time.Sleep(time.Second)
	if st := e.runStatus(run); st != runtime.StatusWaitingApproval {
		t.Fatalf("run advanced without a decision: %s", st)
	}
	var apS string
	if err := e.db.admin().QueryRow(ctx, `SELECT id FROM approvals WHERE action_id = $1`, actS).Scan(&apS); err != nil {
		t.Fatal(err)
	}
	opts, err := ap.BeginAssertion(ctx, contracts.MustParseUUID(apS), auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ap.Decide(ctx, auth, approvals.Decision{ApprovalID: contracts.MustParseUUID(apS), Allow: true,
		Assertion: authn.Assert(approvalstest.Options{Origin: testOrigin, RPID: testRPID, Challenge: opts.Challenge})}); err != nil {
		t.Fatalf("decide: %v", err)
	}
	stats := e.dispatchUntil(d, "wakeup", e.outboxDelivered(runtime.EventApprovalWakeup, run))
	if stats.Signalled != 1 {
		t.Fatalf("wakeup relay stats = %s", fmtStats(stats))
	}
	e.waitStatus(run, runtime.StatusSucceeded, time.Minute)
	if n := e.count(`SELECT count(*) FROM inbox WHERE consumer = $1`, runtime.InboxConsumerWakeup); n != 1 {
		t.Fatalf("wakeup inbox rows = %d", n)
	}
	// The workflow history carries IDs only: no args/note content.
	for _, h := range histories(t, e.ts.client, runtime.WorkflowID(run)) {
		b, _ := json.Marshal(h)
		if bytes.Contains(b, []byte("synthetic runtime note")) {
			t.Fatal("proposal content leaked into workflow history")
		}
	}
	// The single attempt (mutations enabled by the supervisor first).
	mustExec(t, e.db.conn("pa_supervisor"), `UPDATE system_state SET mutation_enabled = true, revision = revision + 1 WHERE singleton`)
	out, err := bk.Dispatch(ctx, act)
	if err != nil || out.State != actionledger.StateConfirmed {
		t.Fatalf("dispatch = %+v %v", out, err)
	}
	if got := srv.EffectsFor(actionledger.IdempotencyKey(act)); got != 1 {
		t.Fatalf("independent effects = %d", got)
	}
	t.Logf("run %s succeeded after real-ledger approval; action %s confirmed, effects 1", run, act)
}
