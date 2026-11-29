package sandbox

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

// PGStore mirrors leases into sandbox_leases/sandbox_events as pa_supervisor
// (migration 00008). Every statement is parameterized and single-statement
// atomic (lease + event in one CTE), so it never needs a nested transaction.
type PGStore struct {
	DB store.DBTX
}

// ErrCASConflict is returned when the DB row's generation is not the
// expected one (concurrent writer or lost update).
var ErrCASConflict = errors.New("sandbox: lease generation conflict")

// ErrProfileDrift is returned when a registered profile revision differs
// from the supervisor's fixed profile (template digest drift).
var ErrProfileDrift = errors.New("sandbox: registered profile differs")

// RegisterProfile inserts the fixed profile revision if absent and verifies
// an existing row is identical.
func (s PGStore) RegisterProfile(ctx context.Context, p Profile) error {
	q, err := json.Marshal(p.Quota)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO sandbox_profiles (id, revision, template_digest, domain, network_policy_ref, quota, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id, revision) DO NOTHING`,
		p.ID, p.Revision, p.TemplateDigest[:], string(p.Domain), string(p.Network), q, p.Enabled); err != nil {
		return err
	}
	var same bool
	if err := s.DB.QueryRow(ctx, `SELECT template_digest = $3 AND domain = $4 AND network_policy_ref = $5 AND quota = $6::jsonb
		FROM sandbox_profiles WHERE id = $1 AND revision = $2`,
		p.ID, p.Revision, p.TemplateDigest[:], string(p.Domain), string(p.Network), q).Scan(&same); err != nil {
		return err
	}
	if !same {
		return ErrProfileDrift
	}
	return nil
}

// Insert records a provisioning lease and its event only if system_state is
// not halted and its fence equals l.Fence (row-locked FOR SHARE so a
// concurrent halt serializes before or after). Zero rows => ErrStaleFence.
func (s PGStore) Insert(ctx context.Context, l SandboxLease) error {
	q, err := json.Marshal(l.Quota)
	if err != nil {
		return err
	}
	tag, err := s.DB.Exec(ctx, `WITH f AS (
			SELECT 1 FROM system_state WHERE NOT halted AND restore_epoch = $14 AND halt_generation = $15 FOR SHARE
		), l AS (
			INSERT INTO sandbox_leases (id, owner_id, run_id, profile_id, profile_revision, domain, account_id, template_digest,
				sandbox_instance, state, quota, ttl_ms, expires_at, deadline, generation, restore_epoch, halt_generation, last_heartbeat)
			SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, 'provisioning', $10, $11, $12, $13, $16, $14, $15, $17 FROM f
			RETURNING id, owner_id, generation
		)
		INSERT INTO sandbox_events (id, owner_id, lease_id, type, reason_code, generation)
		SELECT $18, owner_id, id, 'provisioning', 'acquire', generation FROM l`,
		l.ID.String(), l.OwnerID.String(), l.RunID.String(), l.ProfileID, l.ProfileRevision, string(l.Domain),
		uuidPtr(l.AccountID), l.TemplateDigest[:], l.Instance, q, l.TTL.Milliseconds(), l.ExpiresAt, l.Deadline,
		l.Fence.RestoreEpoch, l.Fence.HaltGeneration, l.Generation, l.LastHeartbeat, contracts.NewV7().String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrStaleFence
	}
	return nil
}

// Update CAS-updates state/expiry/heartbeat/generation from dbGeneration and
// appends one event, atomically.
func (s PGStore) Update(ctx context.Context, l SandboxLease, dbGeneration int64, event, reason string) error {
	if !identRe.MatchString(reason) {
		reason = "unspecified"
	}
	tag, err := s.DB.Exec(ctx, `WITH u AS (
			UPDATE sandbox_leases SET state = $3, expires_at = $4, last_heartbeat = $5, generation = $6, updated_at = now()
			WHERE id = $1 AND owner_id = $2 AND generation = $7
			RETURNING id, owner_id, generation
		)
		INSERT INTO sandbox_events (id, owner_id, lease_id, type, reason_code, generation)
		SELECT $8, owner_id, id, $9, $10, generation FROM u`,
		l.ID.String(), l.OwnerID.String(), string(l.State), l.ExpiresAt, l.LastHeartbeat, l.Generation, dbGeneration,
		contracts.NewV7().String(), event, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrCASConflict
	}
	return nil
}

func uuidPtr(u *contracts.UUID) any {
	if u == nil {
		return nil
	}
	return u.String()
}

// PGFenceReader reads PA-20 system_state as pa_supervisor. It is the
// supervisor-side adapter of contracts.FenceReader until PA-20's
// internal/systemstate lands (same query, same fail-closed semantics: any
// error means "state unknown").
type PGFenceReader struct {
	DB store.DBTX
}

// Current returns the system fence.
func (r PGFenceReader) Current(ctx context.Context) (contracts.SystemState, error) {
	var st contracts.SystemState
	err := r.DB.QueryRow(ctx, `SELECT halted, mutation_enabled, halt_generation, restore_epoch, revision FROM system_state`).
		Scan(&st.Halted, &st.MutationEnabled, &st.HaltGeneration, &st.RestoreEpoch, &st.Revision)
	if err != nil {
		return contracts.SystemState{}, err
	}
	if err := st.Validate(); err != nil {
		return contracts.SystemState{}, err
	}
	return st, nil
}
