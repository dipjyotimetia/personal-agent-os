package runtime

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// Dispatcher relays root outbox events to Temporal (PA-02 W0-02b):
//
//  1. claim: one short transaction leases up to Batch pending events with
//     FOR UPDATE SKIP LOCKED and a bounded lease (attempts + 1);
//  2. I/O outside any transaction: re-read the fence and the run, then
//     start (run.start) or cancel (run.cancel) the workflow;
//  3. settle: a CAS on (id, lease_owner) marks the event delivered,
//     quarantined or released for retry with backoff.
//
// A start is idempotent: the workflow ID is WorkflowID(runID), the reuse
// policy rejects duplicates and the conflict policy fails, so a second
// start (crash between start and settle, lease expiry, concurrent
// dispatcher) gets WorkflowExecutionAlreadyStarted, which is reconciled by
// describing the existing execution ("ambiguous start query by ID").
//
// Fence rules (INV-10, fail closed): an unreadable fence or a halted
// system releases run.start events without starting anything; a run.start
// whose captured fence is stale (restore epoch or halt generation changed)
// is quarantined, never started (no automatic catch-up). run.cancel only
// stops work and is processed regardless of the fence. Child runs are never
// started here (PA-15 parent API only); a run.start for a non-root run is
// quarantined.
type Dispatcher struct {
	DB        *pgxpool.Pool // pa_worker
	Temporal  client.Client
	Fence     contracts.FenceReader
	Owner     string        // lease owner identity, 1..200 chars
	TaskQueue string        // default TaskQueueAgentWorkflow
	Lease     time.Duration // default 30s
	Batch     int           // default 16
	Backoff   time.Duration // base retry delay, default 2s, capped at 5m
	// CallTimeout bounds each Temporal call; must be below Lease. Default 10s.
	CallTimeout time.Duration
}

// DispatchStats counts outcomes of one RunOnce.
type DispatchStats struct {
	Claimed, Started, AlreadyStarted, Cancelled, Skipped, Quarantined, Released, Signalled int
}

type outboxRow struct {
	ID, EventID, OwnerID, AggregateID contracts.UUID
	EventType                         string
	Fence                             contracts.Fence
	Attempts                          int
	SubjectID                         string // envelope subject_id (approval wakeup: action ID)
}

func (d *Dispatcher) defaults() (lease, backoff, callTimeout time.Duration, batch int, queue string) {
	lease, backoff, callTimeout, batch, queue = d.Lease, d.Backoff, d.CallTimeout, d.Batch, d.TaskQueue
	if lease <= 0 {
		lease = 30 * time.Second
	}
	if backoff <= 0 {
		backoff = 2 * time.Second
	}
	if callTimeout <= 0 || callTimeout >= lease {
		callTimeout = min(10*time.Second, lease/2)
	}
	if batch <= 0 {
		batch = 16
	}
	if queue == "" {
		queue = TaskQueueAgentWorkflow
	}
	return
}

// RunOnce claims and processes one batch. It returns the first
// infrastructure error after processing what it could.
func (d *Dispatcher) RunOnce(ctx context.Context) (DispatchStats, error) {
	var stats DispatchStats
	if d.DB == nil || d.Temporal == nil || d.Fence == nil || len(d.Owner) < 1 || len(d.Owner) > 200 {
		return stats, errors.New("runtime: dispatcher misconfigured")
	}
	lease, _, _, batch, _ := d.defaults()
	rows, err := d.claim(ctx, lease, batch)
	if err != nil {
		return stats, err
	}
	stats.Claimed = len(rows)
	var firstErr error
	for _, r := range rows {
		if err := d.process(ctx, r, &stats); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return stats, firstErr
}

func (d *Dispatcher) claim(ctx context.Context, lease time.Duration, batch int) ([]outboxRow, error) {
	var out []outboxRow
	err := inTx(ctx, d.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, event_id, owner_id, aggregate_id, event_type, restore_epoch,
				halt_generation, attempts, COALESCE(envelope->>'subject_id', '')
			FROM outbox
			WHERE delivered_at IS NULL AND quarantined_at IS NULL AND available_at <= now()
			  AND (lease_until IS NULL OR lease_until < now())
			  AND event_type = ANY($1)
			ORDER BY available_at, id
			LIMIT $2
			FOR UPDATE SKIP LOCKED`, []string{EventRunStart, EventRunCancel, EventApprovalWakeup}, batch)
		if err != nil {
			return err
		}
		ids := []string{}
		for rows.Next() {
			var r outboxRow
			var id, ev, owner, agg string
			if err := rows.Scan(&id, &ev, &owner, &agg, &r.EventType, &r.Fence.RestoreEpoch, &r.Fence.HaltGeneration, &r.Attempts, &r.SubjectID); err != nil {
				rows.Close()
				return err
			}
			var perr error
			r.ID, perr = contracts.ParseUUID(id)
			r.EventID, _ = contracts.ParseUUID(ev)
			r.OwnerID, _ = contracts.ParseUUID(owner)
			r.AggregateID, _ = contracts.ParseUUID(agg)
			if perr != nil {
				rows.Close()
				return perr
			}
			out = append(out, r)
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE outbox SET lease_until = now() + make_interval(secs => $1),
			lease_owner = $2, attempts = attempts + 1 WHERE id = ANY($3)`,
			lease.Seconds(), d.Owner, ids)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("runtime: claim outbox: %w", err)
	}
	return out, nil
}

type runRow struct {
	startMode, status, workflowID string
	cancelRequested               bool
	revision                      int64
	fence                         contracts.Fence
}

func (d *Dispatcher) loadRun(ctx context.Context, r outboxRow) (runRow, error) {
	var rr runRow
	var wf *string
	err := d.DB.QueryRow(ctx, `SELECT start_mode, status, temporal_workflow_id, cancel_requested_at IS NOT NULL,
			revision, fence_epoch, halt_generation
		FROM runs WHERE owner_id = $1 AND id = $2`, r.OwnerID.String(), r.AggregateID.String()).
		Scan(&rr.startMode, &rr.status, &wf, &rr.cancelRequested, &rr.revision, &rr.fence.RestoreEpoch, &rr.fence.HaltGeneration)
	if wf != nil {
		rr.workflowID = *wf
	}
	return rr, err
}

func (d *Dispatcher) process(ctx context.Context, r outboxRow, stats *DispatchStats) error {
	rr, err := d.loadRun(ctx, r)
	if errors.Is(err, pgx.ErrNoRows) {
		stats.Quarantined++
		return d.settle(ctx, r, settleQuarantine, 0)
	}
	if err != nil {
		stats.Released++
		return errors.Join(err, d.settle(ctx, r, settleRelease, r.Attempts))
	}
	// Defence in depth: the stored workflow ID must be the deterministic one.
	if rr.startMode != "root" || rr.workflowID != WorkflowID(r.AggregateID) {
		stats.Quarantined++
		return d.settle(ctx, r, settleQuarantine, 0)
	}
	switch r.EventType {
	case EventRunCancel:
		return d.cancel(ctx, r, rr, stats)
	case EventRunStart:
		return d.start(ctx, r, rr, stats)
	case EventApprovalWakeup:
		return d.wakeup(ctx, r, rr, stats)
	}
	stats.Quarantined++
	return d.settle(ctx, r, settleQuarantine, 0)
}

func (d *Dispatcher) start(ctx context.Context, r outboxRow, rr runRow, stats *DispatchStats) error {
	_, _, callTimeout, _, queue := d.defaults()
	st, err := d.Fence.Current(ctx)
	if err != nil {
		stats.Released++
		return errors.Join(err, d.settle(ctx, r, settleRelease, r.Attempts))
	}
	if r.Fence.StaleAgainst(st.Fence()) || rr.fence.StaleAgainst(st.Fence()) {
		stats.Quarantined++
		return d.settle(ctx, r, settleQuarantine, 0)
	}
	if st.Halted {
		stats.Released++
		return d.settle(ctx, r, settleRelease, r.Attempts)
	}
	switch {
	case IsTerminal(rr.status):
		stats.Skipped++
		return d.settle(ctx, r, settleDelivered, 0)
	case rr.cancelRequested:
		// Cancelled before start: never start it. If a previous dispatcher
		// did start it (crash before settle) the workflow owns the
		// transition and the run.cancel event cancels it; otherwise the run
		// has no workflow, so finalizing here is not a competing transition.
		dctx, dcancel := context.WithTimeout(ctx, callTimeout)
		_, derr := d.Temporal.DescribeWorkflowExecution(dctx, rr.workflowID, "")
		dcancel()
		var nf *serviceerror.NotFound
		if derr == nil {
			stats.AlreadyStarted++
			return d.settle(ctx, r, settleDelivered, 0)
		}
		if !errors.As(derr, &nf) {
			stats.Released++
			return errors.Join(derr, d.settle(ctx, r, settleRelease, r.Attempts))
		}
		if err := finalizeRunTx(ctx, d.DB, r.AggregateID, StatusCancelled, ReasonCancelled); err != nil {
			stats.Released++
			return errors.Join(err, d.settle(ctx, r, settleRelease, r.Attempts))
		}
		stats.Cancelled++
		return d.settle(ctx, r, settleDelivered, 0)
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	_, err = d.Temporal.ExecuteWorkflow(cctx, client.StartWorkflowOptions{
		ID:                                       rr.workflowID,
		TaskQueue:                                queue,
		WorkflowIDReusePolicy:                    enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
		WorkflowIDConflictPolicy:                 enumspb.WORKFLOW_ID_CONFLICT_POLICY_FAIL,
		WorkflowExecutionErrorWhenAlreadyStarted: true,
	}, WorkflowAgentRun, RunInput{RunID: r.AggregateID, Revision: rr.revision})
	var already *serviceerror.WorkflowExecutionAlreadyStarted
	switch {
	case err == nil:
		stats.Started++
		return d.settle(ctx, r, settleDelivered, 0)
	case errors.As(err, &already):
		// Ambiguous start: confirm the existing execution by ID.
		if _, derr := d.Temporal.DescribeWorkflowExecution(cctx, rr.workflowID, ""); derr != nil {
			stats.Released++
			return errors.Join(derr, d.settle(ctx, r, settleRelease, r.Attempts))
		}
		stats.AlreadyStarted++
		return d.settle(ctx, r, settleDelivered, 0)
	default:
		// Temporal unavailable or start outcome unknown: keep the durable
		// request and retry with backoff; a later start is idempotent.
		stats.Released++
		return errors.Join(err, d.settle(ctx, r, settleRelease, r.Attempts))
	}
}

// wakeup relays an approval wakeup (W0-03) as the IDs-only approval-wakeup
// signal. It confers no authority: the workflow re-reads the decision from
// the ledger through ActionPort. A closed or missing workflow has nothing to
// wake (delivered); a malformed subject is quarantined. Wakeups are not
// mutations, so they are delivered regardless of the fence.
func (d *Dispatcher) wakeup(ctx context.Context, r outboxRow, rr runRow, stats *DispatchStats) error {
	_, _, callTimeout, _, _ := d.defaults()
	actionID, err := contracts.ParseUUID(r.SubjectID)
	if err != nil {
		stats.Quarantined++
		return d.settle(ctx, r, settleQuarantine, 0)
	}
	if IsTerminal(rr.status) {
		stats.Skipped++
		return d.settle(ctx, r, settleDelivered, 0)
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	err = d.Temporal.SignalWorkflow(cctx, rr.workflowID, "", SignalApprovalWakeup,
		ApprovalWakeup{EventID: r.EventID, ActionID: actionID})
	var notFound *serviceerror.NotFound
	switch {
	case err == nil:
		stats.Signalled++
		return d.settle(ctx, r, settleDelivered, 0)
	case errors.As(err, &notFound):
		stats.Skipped++
		return d.settle(ctx, r, settleDelivered, 0)
	default:
		stats.Released++
		return errors.Join(err, d.settle(ctx, r, settleRelease, r.Attempts))
	}
}

func (d *Dispatcher) cancel(ctx context.Context, r outboxRow, rr runRow, stats *DispatchStats) error {
	_, _, callTimeout, _, _ := d.defaults()
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	err := d.Temporal.CancelWorkflow(cctx, rr.workflowID, "")
	var notFound *serviceerror.NotFound
	switch {
	case err == nil, errors.As(err, &notFound):
		// NotFound: never started (the start event finalizes the run) or
		// already closed.
		stats.Cancelled++
		return d.settle(ctx, r, settleDelivered, 0)
	default:
		stats.Released++
		return errors.Join(err, d.settle(ctx, r, settleRelease, r.Attempts))
	}
}

type settleKind int

const (
	settleDelivered settleKind = iota
	settleRelease
	settleQuarantine
)

// settle updates the event only if this dispatcher still holds the lease.
func (d *Dispatcher) settle(ctx context.Context, r outboxRow, kind settleKind, attempts int) error {
	_, backoff, _, _, _ := d.defaults()
	ctx = context.WithoutCancel(ctx)
	var sql string
	args := []any{r.ID.String(), d.Owner}
	switch kind {
	case settleDelivered:
		sql = `UPDATE outbox SET delivered_at = now(), lease_until = NULL, lease_owner = NULL
			WHERE id = $1 AND lease_owner = $2 AND delivered_at IS NULL`
	case settleQuarantine:
		sql = `UPDATE outbox SET quarantined_at = now(), lease_until = NULL, lease_owner = NULL
			WHERE id = $1 AND lease_owner = $2 AND delivered_at IS NULL`
	case settleRelease:
		delay := backoff
		for i := 1; i < attempts && delay < 5*time.Minute; i++ {
			delay *= 2
		}
		delay = min(delay, 5*time.Minute)
		sql = `UPDATE outbox SET available_at = now() + make_interval(secs => $3), lease_until = NULL, lease_owner = NULL
			WHERE id = $1 AND lease_owner = $2 AND delivered_at IS NULL`
		args = append(args, delay.Seconds())
	}
	if _, err := d.DB.Exec(ctx, sql, args...); err != nil {
		return fmt.Errorf("runtime: settle outbox: %w", err)
	}
	return nil
}
