//go:build integration

package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	enumspb "go.temporal.io/api/enums/v1"
	historypb "go.temporal.io/api/history/v1"
	"go.temporal.io/api/temporalproto"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/runtime"
	"github.com/dipjyotimetia/personal-agent-os/internal/runtime/runtimetest"
	"github.com/dipjyotimetia/personal-agent-os/internal/systemstate"
)

// recordContinueAsNewEvents is the Continue-As-New threshold used when the
// committed replay fixtures were recorded. Replay must use the same value
// (internal/runtime/replay_test.go uses the same constant).
const recordContinueAsNewEvents = 40

// rtEnv is one W0-02 integration scenario: a fresh app database (all
// migrations, seeded synthetic owner, fence opened by the supervisor role),
// the shared real Temporal server and per-test task queues.
type rtEnv struct {
	t          *testing.T
	db         *testDB
	ts         *temporalStack
	own        owner
	auth       contracts.AuthContext
	worker     *pgxpool.Pool // pa_worker
	api        *pgxpool.Pool // pa_api
	model      *runtimetest.MockModel
	actions    *runtimetest.Actions
	port       runtime.ActionPort // optional override (W0-03 broker ActionPort)
	agentQueue string
	cfg        runtime.WorkflowConfig
}

func newRTEnv(t *testing.T) *rtEnv {
	t.Helper()
	ts := needTemporal(t)
	d := newDB(t, 0)
	e := &rtEnv{t: t, db: d, ts: ts, own: seedOwner(t, d), model: &runtimetest.MockModel{},
		actions: &runtimetest.Actions{Proposals: map[int32]int{}}}
	suffix := randHex(4)
	e.agentQueue = "agent-workflow-v1-it-" + suffix
	e.cfg = runtime.WorkflowConfig{
		ModelTaskQueue: "model-activity-v1-it-" + suffix, ActivityTimeout: 10 * time.Second,
		ModelStartToClose: 5 * time.Second, ModelScheduleToClose: time.Minute,
		ApprovalTimeout: 10 * time.Minute, ContinueAsNewEvents: recordContinueAsNewEvents,
	}
	e.worker = e.pool("pa_worker")
	e.api = e.pool("pa_api")
	owner := contracts.MustParseUUID(e.own.ID)
	e.auth = contracts.AuthContext{
		Principal: contracts.Principal{OwnerID: owner, SubjectID: owner, Role: contracts.RoleOwner, Channel: contracts.ChannelWeb},
		SessionID: contracts.NewV7(), AuthenticationMethod: contracts.AuthMethodPasskey, AuthTime: time.Now(), UVVerified: true,
	}
	setFence(t, d, false, 0)
	return e
}

func (e *rtEnv) pool(role string) *pgxpool.Pool {
	e.t.Helper()
	cfg, err := pgxpool.ParseConfig(e.db.dsn(role))
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "pa"
	cfg.MaxConns = 8
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(p.Close)
	return p
}

// setFence is the documented test-only way to open or move the PA-20 fence:
// a CAS UPDATE through the pa_supervisor role (the only role with UPDATE on
// system_state), exactly what a future supervisor halt/resume path does.
// Production code never bypasses the fence check; this only changes the
// state that the check reads. bumpHalt advances halt_generation.
func setFence(t *testing.T, d *testDB, halted bool, bumpHalt int64) {
	t.Helper()
	sup := d.conn("pa_supervisor")
	mustExec(t, sup, `UPDATE system_state SET halted = $1, halt_generation = halt_generation + $2,
		revision = revision + 1, reason_code = 'synthetic_test_fence', updated_at = now() WHERE singleton`, halted, bumpHalt)
}

func (e *rtEnv) acts() *runtime.Activities {
	var port runtime.ActionPort = e.actions
	if e.port != nil {
		port = e.port // W0-03: real broker ActionPort
	}
	return &runtime.Activities{DB: e.worker, Model: e.model, Context: runtimetest.Context{}, Actions: port}
}

func (e *rtEnv) workflows() *runtime.Workflows { return &runtime.Workflows{Config: e.cfg} }

type workers struct{ agent, model worker.Worker }

func (w workers) stop() {
	w.agent.Stop()
	w.model.Stop()
}

// startWorkers starts the agent and model workers. modelOverride, if set,
// replaces CompleteModelStep (fault injection).
func (e *rtEnv) startWorkers(modelOverride any) workers {
	e.t.Helper()
	opts := worker.Options{Identity: "pa-it-worker"}
	agent, model := runtime.NewWorkers(e.ts.client, e.workflows(), e.acts(), e.agentQueue, opts)
	if modelOverride != nil {
		model = worker.New(e.ts.client, e.cfg.ModelTaskQueue, opts)
		model.RegisterActivityWithOptions(modelOverride, activityName(runtime.ActCompleteModelStep))
	}
	if err := agent.Start(); err != nil {
		e.t.Fatal(err)
	}
	if err := model.Start(); err != nil {
		agent.Stop()
		e.t.Fatal(err)
	}
	w := workers{agent, model}
	var once sync.Once
	e.t.Cleanup(func() { once.Do(w.stop) })
	return w
}

func (e *rtEnv) dispatcher(name string, c client.Client) *runtime.Dispatcher {
	return &runtime.Dispatcher{DB: e.worker, Temporal: c, Fence: systemstate.Reader{DB: e.worker}, Owner: name,
		TaskQueue: e.agentQueue, Lease: 20 * time.Second, Backoff: 100 * time.Millisecond, CallTimeout: 5 * time.Second}
}

func (e *rtEnv) request(maxSteps int32) runtime.RootRunRequest {
	return runtime.RootRunRequest{
		SessionID: contracts.MustParseUUID(e.own.Session), BotID: contracts.MustParseUUID(e.own.Bot),
		Mode: runtime.ModeWorkflow, Origin: "chat",
		Labels: contracts.LabelEnvelope{Integrity: contracts.IntegrityOwnerConfirmed,
			Confidentiality: contracts.ConfidentialityPersonal, Residency: contracts.ResidencyHostedAllowed},
		Deadline: time.Now().Add(2 * time.Hour), MaxSteps: maxSteps, PolicyRevision: e.own.PolicyVersion,
		CorrelationID: contracts.NewV7(),
	}
}

func (e *rtEnv) createRun(maxSteps int32) contracts.UUID {
	e.t.Helper()
	id, err := runtime.CreateRootRun(context.Background(), e.api, e.auth, e.request(maxSteps))
	if err != nil {
		e.t.Fatalf("create root run: %v", err)
	}
	return id
}

// dispatchUntil runs the dispatcher until cond holds.
func (e *rtEnv) dispatchUntil(d *runtime.Dispatcher, what string, cond func() bool) runtime.DispatchStats {
	e.t.Helper()
	var total runtime.DispatchStats
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			e.t.Fatalf("dispatch: timed out waiting for %s (stats %+v)", what, total)
		}
		s, _ := d.RunOnce(context.Background())
		addStats(&total, s)
		time.Sleep(50 * time.Millisecond)
	}
	return total
}

func addStats(t *runtime.DispatchStats, s runtime.DispatchStats) {
	t.Claimed += s.Claimed
	t.Started += s.Started
	t.AlreadyStarted += s.AlreadyStarted
	t.Cancelled += s.Cancelled
	t.Skipped += s.Skipped
	t.Quarantined += s.Quarantined
	t.Released += s.Released
	t.Signalled += s.Signalled
}

func (e *rtEnv) runStatus(id contracts.UUID) string {
	e.t.Helper()
	var s string
	if err := e.worker.QueryRow(context.Background(), `SELECT status FROM runs WHERE id = $1`, id.String()).Scan(&s); err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *rtEnv) waitStatus(id contracts.UUID, want string, timeout time.Duration) {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := e.runStatus(id)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("run %s status = %s, want %s", id, got, want)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (e *rtEnv) outboxDelivered(eventType string, run contracts.UUID) func() bool {
	return func() bool {
		var n int
		_ = e.worker.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type = $1
			AND aggregate_id = $2 AND (delivered_at IS NOT NULL OR quarantined_at IS NOT NULL)`, eventType, run.String()).Scan(&n)
		return n > 0
	}
}

func (e *rtEnv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.worker.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		e.t.Fatalf("count %q: %v", firstLine(q), err)
	}
	return n
}

func (e *rtEnv) signal(run contracts.UUID, name string, arg any) {
	e.t.Helper()
	if err := e.ts.client.SignalWorkflow(context.Background(), runtime.WorkflowID(run), "", name, arg); err != nil {
		e.t.Fatalf("signal %s: %v", name, err)
	}
}

// histories returns every execution history of the logical workflow,
// following the Continue-As-New chain from the first run.
func histories(t *testing.T, c client.Client, wfID string) []*historypb.History {
	t.Helper()
	latest := fetchHistory(t, c, wfID, "")
	first := latest.Events[0].GetWorkflowExecutionStartedEventAttributes().GetFirstExecutionRunId()
	var out []*historypb.History
	run := first
	for i := 0; i < 100; i++ {
		h := fetchHistory(t, c, wfID, run)
		out = append(out, h)
		last := h.Events[len(h.Events)-1]
		if can := last.GetWorkflowExecutionContinuedAsNewEventAttributes(); can != nil {
			run = can.GetNewExecutionRunId()
			continue
		}
		return out
	}
	t.Fatal("continue-as-new chain too long")
	return nil
}

func fetchHistory(t *testing.T, c client.Client, wfID, runID string) *historypb.History {
	t.Helper()
	it := c.GetWorkflowHistory(context.Background(), wfID, runID, false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
	h := &historypb.History{}
	for it.HasNext() {
		ev, err := it.Next()
		if err != nil {
			t.Fatalf("history %s: %v", wfID, err)
		}
		h.Events = append(h.Events, ev)
	}
	if len(h.Events) == 0 {
		t.Fatalf("empty history for %s", wfID)
	}
	return h
}

// maybeRecordFixture writes h as a replay fixture when
// PA_RECORD_TEMPORAL_FIXTURES=1 (synthetic data only; reviewed before commit).
func maybeRecordFixture(t *testing.T, name string, h *historypb.History) {
	t.Helper()
	if os.Getenv("PA_RECORD_TEMPORAL_FIXTURES") != "1" {
		return
	}
	// The SDK names sticky task queues "<hostname>:<uuid>"; replace them so
	// no host identity enters the repository (replay ignores queue names).
	h = runtimetest.CloneHistory(h)
	for _, ev := range h.Events {
		if a := ev.GetWorkflowTaskScheduledEventAttributes(); a != nil && a.GetTaskQueue().GetKind() == enumspb.TASK_QUEUE_KIND_STICKY {
			a.TaskQueue.Name = "pa-it-sticky"
		}
	}
	b, err := temporalproto.CustomJSONMarshalOptions{Indent: "  "}.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join("..", "fixtures", "temporal", name)
	if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("recorded fixture %s (%d events)", p, len(h.Events))
}

func fmtStats(s runtime.DispatchStats) string { return fmt.Sprintf("%+v", s) }
