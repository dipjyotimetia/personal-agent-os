//go:build integration

package integration

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	historypb "go.temporal.io/api/history/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/runtime"
	"github.com/dipjyotimetia/personal-agent-os/internal/runtime/runtimetest"
	"github.com/dipjyotimetia/personal-agent-os/internal/systemstate"
)

func activityName(n string) activity.RegisterOptions { return activity.RegisterOptions{Name: n} }

// ---------------------------------------------------------------- W0-02a

// TestW0_02a_TemporalProductionShape: the server is the pinned release with
// supported Postgres persistence and visibility schemas under two separate,
// non-superuser roles that cannot reach each other's database, and the
// application cluster holds no Temporal role.
func TestW0_02a_TemporalProductionShape(t *testing.T) {
	ts := needTemporal(t)
	ctx := context.Background()
	if ts.ServerVersion != "1.32.2" {
		t.Fatalf("server version = %q, want 1.32.2", ts.ServerVersion)
	}
	if temporal.SDKVersion != "1.52.0" {
		t.Fatalf("SDK version = %q, want 1.52.0", temporal.SDKVersion)
	}
	if ts.PersistenceSchema == "" || ts.VisibilitySchema == "" {
		t.Fatalf("schema versions missing: %q %q", ts.PersistenceSchema, ts.VisibilitySchema)
	}
	t.Logf("server %s sdk %s persistence schema %s visibility schema %s", ts.ServerVersion, temporal.SDKVersion,
		ts.PersistenceSchema, ts.VisibilitySchema)
	for _, c := range []struct{ role, db string }{{persistenceRole, "temporal_visibility"}, {visibilityRole, "temporal"}} {
		if _, err := psqlAs(ctx, ts.pg, c.role, c.db, "SELECT 1"); err == nil {
			t.Errorf("role %s connected to %s", c.role, c.db)
		}
	}
	for _, c := range []struct{ role, db string }{{persistenceRole, "temporal"}, {visibilityRole, "temporal_visibility"}} {
		out, err := psqlAs(ctx, ts.pg, c.role, c.db, "SELECT rolsuper OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = current_user")
		if err != nil || out != "f" {
			t.Errorf("role %s on %s: privileged=%q err=%v", c.role, c.db, out, err)
		}
	}
	admin := mustConnect(t, adminURL.String())
	defer func() { _ = admin.Close(ctx) }()
	var n int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname LIKE 'temporal%'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("temporal roles in app cluster: %d (%v)", n, err)
	}
}

// ---------------------------------------------------------------- W0-02b

// TestPA02_A01_RootRunOutboxAtomic: run + outbox commit together or not at
// all; a halted system creates nothing.
func TestPA02_A01_RootRunOutboxAtomic(t *testing.T) {
	e := newRTEnv(t)
	ctx := context.Background()
	before := e.count(`SELECT count(*) FROM runs`)
	tx, err := e.api.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, err := runtime.CreateRootRunTx(ctx, tx, e.auth, e.request(2))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM runs`); n != before {
		t.Fatalf("rolled back run visible: %d", n)
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE aggregate_id = $1`, id.String()); n != 0 {
		t.Fatalf("rolled back outbox visible: %d", n)
	}
	id = e.createRun(2)
	if n := e.count(`SELECT count(*) FROM outbox WHERE aggregate_id = $1 AND event_type = 'run.start'
		AND delivered_at IS NULL`, id.String()); n != 1 {
		t.Fatalf("outbox rows = %d", n)
	}
	var wf string
	if err := e.worker.QueryRow(ctx, `SELECT temporal_workflow_id FROM runs WHERE id = $1 AND status = 'queued'`, id.String()).Scan(&wf); err != nil || wf != runtime.WorkflowID(id) {
		t.Fatalf("workflow id = %q (%v)", wf, err)
	}
	// Halted: refused, nothing written.
	setFence(t, e.db, true, 0)
	runs := e.count(`SELECT count(*) FROM runs`)
	_, err = runtime.CreateRootRun(ctx, e.api, e.auth, e.request(2))
	if contracts.CodeOf(err) != contracts.CodeHalted {
		t.Fatalf("create while halted: %v, want HALTED", err)
	}
	if n := e.count(`SELECT count(*) FROM runs`); n != runs {
		t.Fatal("run created while halted")
	}
	// Caller-supplied principal that is not an owner is refused.
	bad := e.auth
	bad.Principal.Role = contracts.RoleEmergencyHalt
	if _, err := runtime.CreateRootRun(ctx, e.api, bad, e.request(2)); contracts.CodeOf(err) != contracts.CodeUnauthenticated {
		t.Fatalf("non-owner create: %v", err)
	}
}

// TestPA02_A01_CrashAfterCommitBeforeStartOneWorkflow: the API commits the
// run and dies without touching Temporal (by design it never does); several
// dispatchers race; exactly one root workflow starts and the run completes.
func TestPA02_A01_CrashAfterCommitBeforeStartOneWorkflow(t *testing.T) {
	e := newRTEnv(t)
	ctx := context.Background()
	// "API process": own connection, commit, then the process is gone.
	apiConn := mustConnect(t, e.db.dsn("pa_api"))
	id, err := runtime.CreateRootRun(ctx, apiConn, e.auth, e.request(2))
	if err != nil {
		t.Fatal(err)
	}
	_ = apiConn.Close(ctx) // crash after commit, before any start

	var total runtime.DispatchStats
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d := e.dispatcher("dispatcher-"+string(rune('a'+i)), e.ts.client)
			for j := 0; j < 20; j++ {
				s, _ := d.RunOnce(ctx)
				mu.Lock()
				addStats(&total, s)
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
			}
		}(i)
	}
	wg.Wait()
	if total.Started != 1 || total.AlreadyStarted != 0 || total.Claimed != 1 {
		t.Fatalf("dispatch stats = %s, want exactly one claim and one start", fmtStats(total))
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE aggregate_id = $1 AND delivered_at IS NOT NULL AND attempts = 1`, id.String()); n != 1 {
		t.Fatalf("delivered outbox rows = %d", n)
	}
	desc, err := e.ts.client.DescribeWorkflowExecution(ctx, runtime.WorkflowID(id), "")
	if err != nil {
		t.Fatal(err)
	}
	firstRun := desc.GetWorkflowExecutionInfo().GetExecution().GetRunId()
	// A manual duplicate start with the dispatcher's options is rejected.
	_, err = e.ts.client.ExecuteWorkflow(ctx, client.StartWorkflowOptions{ID: runtime.WorkflowID(id), TaskQueue: e.agentQueue,
		WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE, WorkflowExecutionErrorWhenAlreadyStarted: true},
		runtime.WorkflowAgentRun, runtime.RunInput{RunID: id, Revision: 1})
	var already *serviceerror.WorkflowExecutionAlreadyStarted
	if !errors.As(err, &already) {
		t.Fatalf("duplicate start: %v, want WorkflowExecutionAlreadyStarted", err)
	}
	e.startWorkers(nil)
	e.waitStatus(id, runtime.StatusSucceeded, time.Minute)
	if n := e.count(`SELECT count(*) FROM run_steps WHERE run_id = $1 AND status = 'committed'`, id.String()); n != 2 {
		t.Fatalf("committed steps = %d", n)
	}
	// Re-delivery of the same start event after completion (e.g. a relay
	// that lost its settle) is a no-op: terminal runs are skipped.
	if _, err := e.worker.Exec(ctx, `UPDATE outbox SET delivered_at = NULL WHERE aggregate_id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}
	s := e.dispatchUntil(e.dispatcher("dispatcher-redeliver", e.ts.client), "redelivered", e.outboxDelivered(runtime.EventRunStart, id))
	if s.Skipped != 1 || s.Started != 0 {
		t.Fatalf("redelivery stats = %s", fmtStats(s))
	}
	desc, err = e.ts.client.DescribeWorkflowExecution(ctx, runtime.WorkflowID(id), "")
	if err != nil || desc.GetWorkflowExecutionInfo().GetExecution().GetRunId() != firstRun {
		t.Fatalf("workflow run changed: %v", err)
	}
}

// TestPA02_A01_AmbiguousStartReconciled: a previous dispatcher started the
// workflow and crashed before settling (lease expired). The next dispatcher
// gets AlreadyStarted, confirms by ID and marks delivered; one execution.
func TestPA02_A01_AmbiguousStartReconciled(t *testing.T) {
	e := newRTEnv(t)
	ctx := context.Background()
	id := e.createRun(1)
	// The crashed dispatcher's effect: started with the same deterministic ID.
	run, err := e.ts.client.ExecuteWorkflow(ctx, client.StartWorkflowOptions{ID: runtime.WorkflowID(id), TaskQueue: e.agentQueue},
		runtime.WorkflowAgentRun, runtime.RunInput{RunID: id, Revision: 1})
	if err != nil {
		t.Fatal(err)
	}
	// ...and its expired lease.
	if _, err := e.worker.Exec(ctx, `UPDATE outbox SET lease_owner = 'crashed-dispatcher', lease_until = now() - interval '1 second',
		attempts = 1 WHERE aggregate_id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}
	d := e.dispatcher("dispatcher-b", e.ts.client)
	s := e.dispatchUntil(d, "start delivered", e.outboxDelivered(runtime.EventRunStart, id))
	if s.Started != 0 || s.AlreadyStarted != 1 {
		t.Fatalf("stats = %s, want reconciled already-started", fmtStats(s))
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE aggregate_id = $1 AND delivered_at IS NOT NULL AND attempts = 2`, id.String()); n != 1 {
		t.Fatalf("outbox not delivered after reconciliation")
	}
	e.startWorkers(nil)
	var res runtime.RunResult
	if err := run.Get(ctx, &res); err != nil || res.Status != runtime.StatusSucceeded {
		t.Fatalf("result %+v err %v", res, err)
	}
	desc, err := e.ts.client.DescribeWorkflowExecution(ctx, runtime.WorkflowID(id), "")
	if err != nil || desc.GetWorkflowExecutionInfo().GetExecution().GetRunId() != run.GetRunID() {
		t.Fatalf("second execution exists: %v", err)
	}
}

// TestPA02_A06_TemporalOutageNoBypass: Temporal unreachable keeps the
// durable request pending with backoff (no start, no state change); once
// Temporal is reachable the same event starts exactly one workflow.
func TestPA02_A06_TemporalOutageNoBypass(t *testing.T) {
	e := newRTEnv(t)
	ctx := context.Background()
	id := e.createRun(1)
	dead, err := client.NewLazyClient(client.Options{HostPort: "127.0.0.1:1", Namespace: temporalNamespace,
		Logger: quietTemporalLogger()})
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	d := e.dispatcher("dispatcher-outage", dead)
	d.CallTimeout = 2 * time.Second
	s, err := d.RunOnce(ctx)
	if err == nil || s.Released != 1 || s.Started != 0 {
		t.Fatalf("outage dispatch: stats %s err %v", fmtStats(s), err)
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE aggregate_id = $1 AND delivered_at IS NULL
		AND lease_owner IS NULL AND available_at > now() - interval '1 second' AND attempts = 1`, id.String()); n != 1 {
		t.Fatal("outbox not released with backoff")
	}
	if st := e.runStatus(id); st != runtime.StatusQueued {
		t.Fatalf("run status = %s during outage", st)
	}
	s = e.dispatchUntil(e.dispatcher("dispatcher-ok", e.ts.client), "start delivered", e.outboxDelivered(runtime.EventRunStart, id))
	if s.Started != 1 {
		t.Fatalf("stats = %s", fmtStats(s))
	}
	e.startWorkers(nil)
	e.waitStatus(id, runtime.StatusSucceeded, time.Minute)
}

// TestPA02_A06_DBOutageFailsClosed: with the application database
// unreachable, the fence cannot be read, so neither the dispatcher nor the
// model activity proceeds (no model call, no start) and errors are
// retryable infrastructure errors, never a bypass.
func TestPA02_A06_DBOutageFailsClosed(t *testing.T) {
	e := newRTEnv(t)
	ctx := context.Background()
	id := e.createRun(1)
	key := contracts.StepKey{RunID: id, StepNo: 1}
	ref, err := e.acts().BuildContext(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	down := e.pool("pa_worker")
	down.Close() // outage: every acquire fails
	a := &runtime.Activities{DB: down, Model: e.model, Context: runtimetest.Context{}, Actions: e.actions}
	_, err = a.CompleteModelStep(ctx, key, *ref)
	var ae *temporal.ApplicationError
	if !errors.As(err, &ae) || ae.NonRetryable() || ae.Type() != string(contracts.CodeUnavailable) {
		t.Fatalf("model step during outage: %v, want retryable UNAVAILABLE", err)
	}
	if _, err := a.LoadRun(ctx, id); !errors.As(err, &ae) || ae.NonRetryable() {
		t.Fatalf("LoadRun during outage: %v", err)
	}
	d := e.dispatcher("dispatcher-db-down", e.ts.client)
	d.DB = down
	if s, err := d.RunOnce(ctx); err == nil || s.Started != 0 {
		t.Fatalf("dispatch during outage: %s %v", fmtStats(s), err)
	}
	if n := len(e.model.Calls()); n != 0 {
		t.Fatalf("model calls during outage = %d", n)
	}
	var nf *serviceerror.NotFound
	if _, err := e.ts.client.DescribeWorkflowExecution(ctx, runtime.WorkflowID(id), ""); !errors.As(err, &nf) {
		t.Fatalf("workflow started during outage: %v", err)
	}
	// Fence reader on the down pool fails closed.
	if _, err := (systemstate.Reader{DB: down}).Current(ctx); !errors.Is(err, systemstate.ErrUnavailable) {
		t.Fatalf("fence during outage: %v", err)
	}
}

// TestPA02_DispatchFenceAndChildRules: halted defers starts; a stale fence
// (halt generation moved) quarantines the start; a child run is never
// started by the dispatcher.
func TestPA02_DispatchFenceAndChildRules(t *testing.T) {
	e := newRTEnv(t)
	ctx := context.Background()
	id := e.createRun(1)
	setFence(t, e.db, true, 0)
	d := e.dispatcher("dispatcher-fence", e.ts.client)
	s, _ := d.RunOnce(ctx)
	if s.Released != 1 || s.Started != 0 {
		t.Fatalf("halted dispatch stats = %s", fmtStats(s))
	}
	// Halt generation advanced (halt then resume): the queued start is stale.
	setFence(t, e.db, false, 1)
	s = e.dispatchUntil(d, "start settled", e.outboxDelivered(runtime.EventRunStart, id))
	if s.Quarantined != 1 || s.Started != 0 {
		t.Fatalf("stale dispatch stats = %s", fmtStats(s))
	}
	if n := e.count(`SELECT count(*) FROM outbox WHERE aggregate_id = $1 AND quarantined_at IS NOT NULL`, id.String()); n != 1 {
		t.Fatal("stale event not quarantined")
	}
	var nf *serviceerror.NotFound
	if _, err := e.ts.client.DescribeWorkflowExecution(ctx, runtime.WorkflowID(id), ""); !errors.As(err, &nf) {
		t.Fatalf("stale run started: %v", err)
	}

	// Child run with a forged root start event: quarantined, never started.
	child := contracts.NewV7()
	api := e.db.conn("pa_api")
	mustExec(t, api, `INSERT INTO runs (id, owner_id, session_id, bot_id, parent_run_id, root_run_id, mode, start_mode,
		workflow_type, origin, temporal_workflow_id, status, revision, labels, deadline, max_steps, policy_revision,
		fence_epoch, halt_generation) SELECT $1, owner_id, session_id, bot_id, id, id, 'workflow', 'child', 'agent', 'chat',
		$2, 'queued', 1, labels, deadline, 1, policy_revision, 0, 1 FROM runs WHERE id = $3`,
		child.String(), runtime.WorkflowID(child), id.String())
	mustExec(t, api, `INSERT INTO outbox (id, owner_id, event_id, event_type, schema_version, aggregate_id, revision,
		correlation_id, envelope, restore_epoch, halt_generation) VALUES ($1, $2, $3, 'run.start', 1, $4, 1, $5, '{}', 0, 1)`,
		contracts.NewV7().String(), e.own.ID, contracts.NewV7().String(), child.String(), contracts.NewV7().String())
	s = e.dispatchUntil(d, "child settled", e.outboxDelivered(runtime.EventRunStart, child))
	if s.Quarantined != 1 || s.Started != 0 {
		t.Fatalf("child dispatch stats = %s", fmtStats(s))
	}
	if _, err := e.ts.client.DescribeWorkflowExecution(ctx, runtime.WorkflowID(child), ""); !errors.As(err, &nf) {
		t.Fatalf("child run started by dispatcher: %v", err)
	}
}

// ---------------------------------------------------------------- W0-02c

// TestPA02_A02_CrashAfterResponseCommitBeforeAck: the model activity
// commits the response, then its worker dies before acknowledging. The
// retried attempt on a new worker reuses the committed response and its
// step; the model is called once per step.
func TestPA02_A02_CrashAfterResponseCommitBeforeAck(t *testing.T) {
	e := newRTEnv(t)
	acts := e.acts()
	committed := make(chan contracts.Ref, 1)
	var crashed atomic.Bool
	crashy := func(ctx context.Context, key contracts.StepKey, ref contracts.Ref) (*runtime.ModelStepResult, error) {
		res, err := acts.CompleteModelStep(ctx, key, ref)
		if err == nil && key.StepNo == 1 && crashed.CompareAndSwap(false, true) {
			committed <- res.Response
			<-ctx.Done() // hang until the worker is killed; never ack
			return nil, ctx.Err()
		}
		return res, err
	}
	w1 := e.startWorkers(crashy)
	id := e.createRun(2)
	e.dispatchUntil(e.dispatcher("d", e.ts.client), "start", e.outboxDelivered(runtime.EventRunStart, id))
	var first contracts.Ref
	select {
	case first = <-committed:
	case <-time.After(time.Minute):
		t.Fatal("response never committed")
	}
	w1.stop() // kill: activity context cancelled, no completion reported
	e.startWorkers(nil)
	e.waitStatus(id, runtime.StatusSucceeded, 2*time.Minute)
	key := contracts.StepKey{RunID: id, StepNo: 1}
	if n := e.model.CallsFor(key); n != 1 {
		t.Fatalf("model calls for step 1 = %d, want 1", n)
	}
	var resp string
	if err := e.worker.QueryRow(context.Background(), `SELECT response_ref FROM run_steps WHERE run_id = $1 AND step_no = 1
		AND status = 'committed'`, id.String()).Scan(&resp); err != nil || resp != first.ID.String() {
		t.Fatalf("committed response = %q (%v), want reused %s", resp, err, first.ID)
	}
	if n := e.count(`SELECT count(*) FROM artifacts WHERE run_id = $1 AND media_type = 'application/vnd.pa.model-response+json'`, id.String()); n != 2 {
		t.Fatalf("response artifacts = %d, want 2 (one per step)", n)
	}
	if n := e.count(`SELECT count(*) FROM run_steps WHERE run_id = $1`, id.String()); n != 2 {
		t.Fatalf("steps = %d", n)
	}
}

// TestPA02_A02_UnknownAttemptNotResent: the worker dies during the model
// call (claimed, no committed response). The retry reports UNKNOWN_EFFECT,
// the run waits for reconciliation and the model is never called again;
// cancellation then ends the run and leaves the unknown step untouched.
func TestPA02_A02_UnknownAttemptNotResent(t *testing.T) {
	e := newRTEnv(t)
	inCall := make(chan struct{}, 1)
	var once atomic.Bool
	e.model.Hook = func(ctx context.Context, key runtime.ModelCallKey) error {
		if once.CompareAndSwap(false, true) {
			inCall <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	w1 := e.startWorkers(nil)
	id := e.createRun(2)
	d := e.dispatcher("d", e.ts.client)
	e.dispatchUntil(d, "start", e.outboxDelivered(runtime.EventRunStart, id))
	select {
	case <-inCall:
	case <-time.After(time.Minute):
		t.Fatal("model never called")
	}
	w1.stop()
	e.startWorkers(nil)
	e.waitStatus(id, runtime.StatusWaitingReconciliation, 2*time.Minute)
	if n := len(e.model.Calls()); n != 1 {
		t.Fatalf("model calls = %d, want 1 (no blind resend)", n)
	}
	if err := runtime.RequestCancel(context.Background(), e.api, e.auth, id, contracts.NewV7()); err != nil {
		t.Fatal(err)
	}
	e.dispatchUntil(d, "cancel", e.outboxDelivered(runtime.EventRunCancel, id))
	e.waitStatus(id, runtime.StatusCancelled, time.Minute)
	if n := e.count(`SELECT count(*) FROM run_steps WHERE run_id = $1 AND step_no = 1 AND status = 'running'
		AND response_ref IS NULL`, id.String()); n != 1 {
		t.Fatal("unknown attempt was rewritten")
	}
	if n := len(e.model.Calls()); n != 1 {
		t.Fatalf("model calls after cancel = %d", n)
	}
}

// TestPA02_A03_ConcurrentStepCompletionCAS: racing activity attempts (no
// Temporal) create one step, one model call, one response and one commit.
func TestPA02_A03_ConcurrentStepCompletionCAS(t *testing.T) {
	e := newRTEnv(t)
	ctx := context.Background()
	id := e.createRun(1)
	a := e.acts()
	key := contracts.StepKey{RunID: id, StepNo: 1}
	const n = 8
	refs := make([]*contracts.Ref, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); refs[i], _ = a.BuildContext(ctx, key) }(i)
	}
	wg.Wait()
	for i := 1; i < n; i++ {
		if refs[i] == nil || refs[0] == nil || !refs[i].SameIdentity(*refs[0]) {
			t.Fatalf("BuildContext %d returned a different context ref", i)
		}
	}
	results := make([]*runtime.ModelStepResult, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results[i], errs[i] = a.CompleteModelStep(ctx, key, *refs[0]) }(i)
	}
	wg.Wait()
	fresh, reused, unknown := 0, 0, 0
	for i := 0; i < n; i++ {
		switch {
		case errs[i] == nil && !results[i].Reused:
			fresh++
		case errs[i] == nil:
			reused++
		case strings.Contains(errs[i].Error(), runtime.ErrTypeUnknownEffect):
			unknown++ // observed the in-flight claim: conservative, never resends
		default:
			t.Fatalf("attempt %d: %v", i, errs[i])
		}
	}
	if fresh != 1 || len(e.model.Calls()) != 1 {
		t.Fatalf("fresh=%d reused=%d unknown=%d model calls=%d, want exactly one call", fresh, reused, unknown, len(e.model.Calls()))
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); errs[i] = a.CommitStep(ctx, key) }(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
	}
	if c := e.count(`SELECT count(*) FROM run_steps WHERE run_id = $1 AND status = 'committed'`, id.String()); c != 1 {
		t.Fatalf("committed rows = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM artifacts WHERE run_id = $1`, id.String()); c != 2 {
		t.Fatalf("artifacts = %d, want context + response", c)
	}
}

// TestPA02_A03_DuplicateSignalNoDoubleStep: duplicate, foreign, early and
// concurrent wakeup signals on a real server advance the step once; inbox
// records each event once; the decision comes from the ledger port.
func TestPA02_A03_DuplicateSignalNoDoubleStep(t *testing.T) {
	e := newRTEnv(t)
	e.actions.Proposals[1] = 1
	e.startWorkers(nil)
	id := e.createRun(2)
	e.dispatchUntil(e.dispatcher("d", e.ts.client), "start", e.outboxDelivered(runtime.EventRunStart, id))
	e.waitStatus(id, runtime.StatusWaitingApproval, time.Minute)
	act := e.actions.ActionIDs(contracts.StepKey{RunID: id, StepNo: 1})
	if len(act) != 1 {
		t.Fatalf("actions = %v", act)
	}
	ev1 := contracts.NewV7()
	e.signal(id, runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: ev1, ActionID: act[0]}) // still pending
	e.signal(id, runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: ev1, ActionID: act[0]}) // duplicate
	e.signal(id, runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: contracts.NewV7(), ActionID: contracts.NewV7()})
	time.Sleep(2 * time.Second)
	if st := e.runStatus(id); st != runtime.StatusWaitingApproval {
		t.Fatalf("advanced without decision: %s", st)
	}
	e.actions.Decide(act[0], contracts.EffectAllow)
	ev2 := contracts.NewV7()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = e.ts.client.SignalWorkflow(context.Background(), runtime.WorkflowID(id), "", runtime.SignalApprovalWakeup,
				runtime.ApprovalWakeup{EventID: ev2, ActionID: act[0]})
		}()
	}
	wg.Wait()
	e.waitStatus(id, runtime.StatusSucceeded, time.Minute)
	if n := e.count(`SELECT count(*) FROM run_steps WHERE run_id = $1 AND status = 'committed'`, id.String()); n != 2 {
		t.Fatalf("committed steps = %d", n)
	}
	if n := len(e.model.Calls()); n != 2 {
		t.Fatalf("model calls = %d, want 2", n)
	}
	for _, ev := range []contracts.UUID{ev1, ev2} {
		if n := e.count(`SELECT count(*) FROM inbox WHERE consumer = $1 AND event_id = $2`, runtime.InboxConsumerWakeup, ev.String()); n != 1 {
			t.Fatalf("inbox rows for event = %d", n)
		}
	}
}

// ---------------------------------------------------------------- W0-02d

// TestPA02_A04_CancelQueuedBeforeDispatch: cancelled before the dispatcher
// ran: never started, no model call.
func TestPA02_A04_CancelQueuedBeforeDispatch(t *testing.T) {
	e := newRTEnv(t)
	ctx := context.Background()
	id := e.createRun(2)
	if err := runtime.RequestCancel(ctx, e.api, e.auth, id, contracts.NewV7()); err != nil {
		t.Fatal(err)
	}
	if err := runtime.RequestCancel(ctx, e.api, e.auth, id, contracts.NewV7()); err != nil {
		t.Fatalf("idempotent cancel: %v", err)
	}
	e.startWorkers(nil)
	d := e.dispatcher("d", e.ts.client)
	e.dispatchUntil(d, "both events", func() bool {
		return e.outboxDelivered(runtime.EventRunStart, id)() && e.outboxDelivered(runtime.EventRunCancel, id)()
	})
	e.waitStatus(id, runtime.StatusCancelled, 10*time.Second)
	var nf *serviceerror.NotFound
	if _, err := e.ts.client.DescribeWorkflowExecution(ctx, runtime.WorkflowID(id), ""); !errors.As(err, &nf) {
		t.Fatalf("cancelled queued run was started: %v", err)
	}
	if n := len(e.model.Calls()); n != 0 {
		t.Fatalf("model calls = %d", n)
	}
	if err := runtime.RequestCancel(ctx, e.api, e.auth, id, contracts.NewV7()); contracts.CodeOf(err) != contracts.CodeConflict {
		t.Fatalf("cancel terminal run: %v, want CONFLICT", err)
	}
}

// TestPA02_A04_CancelWaitingApprovalAndRunning: cancel while waiting for
// approval stops the run; no further model call or step.
func TestPA02_A04_CancelWaitingApprovalAndRunning(t *testing.T) {
	e := newRTEnv(t)
	e.actions.Proposals[1] = 1
	e.startWorkers(nil)
	id := e.createRun(3)
	d := e.dispatcher("d", e.ts.client)
	e.dispatchUntil(d, "start", e.outboxDelivered(runtime.EventRunStart, id))
	e.waitStatus(id, runtime.StatusWaitingApproval, time.Minute)
	if err := runtime.RequestCancel(context.Background(), e.api, e.auth, id, contracts.NewV7()); err != nil {
		t.Fatal(err)
	}
	e.dispatchUntil(d, "cancel", e.outboxDelivered(runtime.EventRunCancel, id))
	e.waitStatus(id, runtime.StatusCancelled, time.Minute)
	if n := len(e.model.Calls()); n != 1 {
		t.Fatalf("model calls = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM run_steps WHERE run_id = $1 AND status = 'committed'`, id.String()); n != 0 {
		t.Fatalf("committed after cancel = %d", n)
	}

	// Running: cancel while the model call is in flight; the in-flight
	// effect completes and is recorded, nothing new is dispatched.
	e2 := newRTEnv(t)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	e2.model.Hook = func(ctx context.Context, key runtime.ModelCallKey) error {
		if key.StepNo == 1 {
			started <- struct{}{}
			<-release
		}
		return nil
	}
	e2.startWorkers(nil)
	id2 := e2.createRun(3)
	d2 := e2.dispatcher("d", e2.ts.client)
	e2.dispatchUntil(d2, "start", e2.outboxDelivered(runtime.EventRunStart, id2))
	<-started
	if err := runtime.RequestCancel(context.Background(), e2.api, e2.auth, id2, contracts.NewV7()); err != nil {
		t.Fatal(err)
	}
	e2.dispatchUntil(d2, "cancel", e2.outboxDelivered(runtime.EventRunCancel, id2))
	e2.waitStatus(id2, runtime.StatusCancelled, time.Minute)
	close(release)
	time.Sleep(2 * time.Second)
	if n := len(e2.model.Calls()); n != 1 {
		t.Fatalf("model calls = %d, want only the in-flight one", n)
	}
	if n := e2.count(`SELECT count(*) FROM run_steps WHERE run_id = $1 AND step_no > 1`, id2.String()); n != 0 {
		t.Fatalf("steps after cancel = %d", n)
	}
	if st := e2.runStatus(id2); st != runtime.StatusCancelled {
		t.Fatalf("terminal outcome changed: %s", st)
	}
}

// TestPA02_A04_HaltPausesThenCancelOrResume: a halt before the model claim
// pauses the run without a model call; one paused run is cancelled (cancel
// is processed while halted); another resumes after the fence reopens.
func TestPA02_A04_HaltPausesThenCancelOrResume(t *testing.T) {
	e := newRTEnv(t)
	idCancel := e.createRun(1)
	idResume := e.createRun(1)
	d := e.dispatcher("d", e.ts.client)
	e.dispatchUntil(d, "starts", func() bool {
		return e.outboxDelivered(runtime.EventRunStart, idCancel)() && e.outboxDelivered(runtime.EventRunStart, idResume)()
	})
	setFence(t, e.db, true, 0)
	e.startWorkers(nil)
	e.waitStatus(idCancel, runtime.StatusPaused, time.Minute)
	e.waitStatus(idResume, runtime.StatusPaused, time.Minute)
	if n := len(e.model.Calls()); n != 0 {
		t.Fatalf("model called while halted: %d", n)
	}
	if err := runtime.RequestCancel(context.Background(), e.api, e.auth, idCancel, contracts.NewV7()); err != nil {
		t.Fatal(err)
	}
	e.dispatchUntil(d, "cancel", e.outboxDelivered(runtime.EventRunCancel, idCancel))
	e.waitStatus(idCancel, runtime.StatusCancelled, time.Minute)
	// Resume signal while still halted: stays paused.
	e.signal(idResume, runtime.SignalResume, runtime.ResumeSignal{EventID: contracts.NewV7()})
	time.Sleep(2 * time.Second)
	if st := e.runStatus(idResume); st != runtime.StatusPaused {
		t.Fatalf("resumed while halted: %s", st)
	}
	setFence(t, e.db, false, 0)
	e.signal(idResume, runtime.SignalResume, runtime.ResumeSignal{EventID: contracts.NewV7()})
	e.waitStatus(idResume, runtime.StatusSucceeded, time.Minute)
	if n := len(e.model.Calls()); n != 1 {
		t.Fatalf("model calls = %d, want 1 (resumed run only)", n)
	}
}

// TestPA02_A05_ContinueAsNewPreservesIDsAndApprovals: a long run crosses
// Continue-As-New several times; the logical workflow ID and run ID stay,
// every step commits once, an approval after Continue-As-New resolves, and
// each recorded history replays against the current workflow code.
func TestPA02_A05_ContinueAsNewPreservesIDsAndApprovals(t *testing.T) {
	e := newRTEnv(t)
	const steps = 6
	e.actions.Proposals[4] = 1
	e.startWorkers(nil)
	id := e.createRun(steps)
	e.dispatchUntil(e.dispatcher("d", e.ts.client), "start", e.outboxDelivered(runtime.EventRunStart, id))
	e.waitStatus(id, runtime.StatusWaitingApproval, 2*time.Minute)
	act := e.actions.ActionIDs(contracts.StepKey{RunID: id, StepNo: 4})
	if len(act) != 1 {
		t.Fatalf("step 4 actions = %v", act)
	}
	e.actions.Decide(act[0], contracts.EffectAllow)
	e.signal(id, runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: contracts.NewV7(), ActionID: act[0]})
	e.waitStatus(id, runtime.StatusSucceeded, 2*time.Minute)
	for s := 1; s <= steps; s++ {
		if n := e.count(`SELECT count(*) FROM run_steps WHERE run_id = $1 AND step_no = $2 AND status = 'committed'`, id.String(), s); n != 1 {
			t.Fatalf("step %d committed %d times", s, n)
		}
	}
	if n := len(e.model.Calls()); n != steps {
		t.Fatalf("model calls = %d", n)
	}
	hs := histories(t, e.ts.client, runtime.WorkflowID(id))
	if len(hs) < 2 {
		t.Fatalf("executions = %d, want Continue-As-New", len(hs))
	}
	for i, h := range hs {
		start := h.Events[0].GetWorkflowExecutionStartedEventAttributes()
		if start.GetWorkflowType().GetName() != runtime.WorkflowAgentRun {
			t.Fatalf("execution %d type %s", i, start.GetWorkflowType().GetName())
		}
		if i > 0 && start.GetContinuedExecutionRunId() == "" {
			t.Fatalf("execution %d not continued-as-new", i)
		}
	}
	replayAll(t, e.cfg, hs)
	for i, h := range hs {
		maybeRecordFixture(t, "agentrun-v1-can-approval-"+string(rune('a'+i))+".json", h)
	}
	t.Logf("continue-as-new executions: %d", len(hs))
}

func replayAll(t *testing.T, cfg runtime.WorkflowConfig, hs []*historypb.History) {
	t.Helper()
	r := worker.NewWorkflowReplayer()
	runtime.RegisterWorkflow(r, &runtime.Workflows{Config: cfg})
	for i, h := range hs {
		if err := r.ReplayWorkflowHistory(quietTemporalLogger(), h); err != nil {
			t.Fatalf("replay execution %d: %v", i, err)
		}
	}
}

// TestPA02_A06_HistoryHasNoContent: full history (every execution) holds
// IDs/refs/status only: the synthetic prompt and response canaries that the
// activities and mock model handled never appear in any decoded field.
// Negative control: a workflow whose input carries the canary is detected.
func TestPA02_A06_HistoryHasNoContent(t *testing.T) {
	e := newRTEnv(t)
	e.actions.Proposals[1] = 1
	e.startWorkers(nil)
	id := e.createRun(2)
	d := e.dispatcher("d", e.ts.client)
	e.dispatchUntil(d, "start", e.outboxDelivered(runtime.EventRunStart, id))
	e.waitStatus(id, runtime.StatusWaitingApproval, time.Minute)
	act := e.actions.ActionIDs(contracts.StepKey{RunID: id, StepNo: 1})
	e.actions.Decide(act[0], contracts.EffectDeny)
	e.signal(id, runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: contracts.NewV7(), ActionID: act[0]})
	e.waitStatus(id, runtime.StatusSucceeded, time.Minute)
	if len(e.model.Calls()) != 2 {
		t.Fatalf("model calls = %d", len(e.model.Calls()))
	}
	hs := histories(t, e.ts.client, runtime.WorkflowID(id))
	events := 0
	for _, h := range hs {
		events += len(h.Events)
		if found := runtimetest.ScanForCanaries(runtimetest.HistoryContent(h)); len(found) > 0 {
			t.Fatalf("history contains content markers: %v", found)
		}
	}
	replayAll(t, e.cfg, hs)
	maybeRecordFixture(t, "agentrun-v1-approval-deny.json", hs[0])
	t.Logf("scanned %d executions, %d events: no content", len(hs), events)

	// Negative control: the scanner must see a canary placed in a payload.
	probeID := "canary-probe-" + randHex(4)
	_, err := e.ts.client.ExecuteWorkflow(context.Background(), client.StartWorkflowOptions{ID: probeID, TaskQueue: "pa-it-probe"},
		"CanaryProbe", map[string]string{"prompt": "synthetic " + runtimetest.Canary})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.ts.client.TerminateWorkflow(context.Background(), probeID, "", "negative control") }()
	ph := fetchHistory(t, e.ts.client, probeID, "")
	if found := runtimetest.ScanForCanaries(runtimetest.HistoryContent(ph)); len(found) != 1 || found[0] != "prompt" {
		t.Fatalf("negative control: scanner found %v, want [prompt]", found)
	}
}

// TestPA02_A05_ReplayNegativeControl: a history recorded from the real
// server fails replay against a workflow with a different command sequence
// (nondeterminism is detected, not silently accepted).
func TestPA02_A05_ReplayNegativeControl(t *testing.T) {
	e := newRTEnv(t)
	e.startWorkers(nil)
	id := e.createRun(1)
	e.dispatchUntil(e.dispatcher("d", e.ts.client), "start", e.outboxDelivered(runtime.EventRunStart, id))
	e.waitStatus(id, runtime.StatusSucceeded, time.Minute)
	hs := histories(t, e.ts.client, runtime.WorkflowID(id))
	maybeRecordFixture(t, "agentrun-v1-single-step.json", hs[0])
	r := worker.NewWorkflowReplayer()
	r.RegisterWorkflowWithOptions(func(ctx workflow.Context, in runtime.RunInput) (runtime.RunResult, error) {
		ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{StartToCloseTimeout: time.Second})
		// Changed code: skips LoadRun and calls a different activity first.
		_ = workflow.ExecuteActivity(ctx, runtime.ActFinalizeRun, runtime.FinalizeInput{}).Get(ctx, nil)
		return runtime.RunResult{}, nil
	}, workflow.RegisterOptions{Name: runtime.WorkflowAgentRun})
	if err := r.ReplayWorkflowHistory(quietTemporalLogger(), hs[0]); err == nil {
		t.Fatal("negative control: changed workflow replayed without nondeterminism error")
	}
}
