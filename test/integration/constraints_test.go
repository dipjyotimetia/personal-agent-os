//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"regexp"
	"slices"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// TestPA01_A04_AUD01_T1_CrossOwnerFKRejected: with two synthetic owners,
// every owner-scoped reference to the other owner's row is rejected by a
// composite FK (SQLSTATE 23503); the same-owner positive controls succeed.
func TestPA01_A04_AUD01_T1_CrossOwnerFKRejected(t *testing.T) {
	d := newDB(t, 0)
	a, b := seedOwner(t, d), seedOwner(t, d)
	api, worker := d.conn("pa_api"), d.conn("pa_worker")

	cases := []struct {
		name string
		conn func() error
	}{
		{"run of B in A's session", func() error {
			r := id()
			return execAs(api, insertRunSQL, r, b.ID, a.Session, b.Bot, r, "wf-"+r, labelsJSON, int64(1))
		}},
		{"run of B with A's bot", func() error {
			r := id()
			return execAs(api, insertRunSQL, r, b.ID, b.Session, a.Bot, r, "wf-"+r, labelsJSON, int64(1))
		}},
		{"child run of B under A's run", func() error {
			r := id()
			return execAs(worker, `INSERT INTO runs (id, owner_id, session_id, bot_id, parent_run_id, root_run_id, mode,
				start_mode, origin, temporal_workflow_id, status, revision, labels, deadline, max_steps, policy_revision,
				fence_epoch, halt_generation) VALUES ($1, $2, $3, $4, $5, $5, 'workflow', 'child', 'delegation', $6, 'queued',
				1, $7, now() + interval '1 hour', 5, 1, 0, 0)`, r, b.ID, b.Session, b.Bot, a.Run, "wf-"+r, labelsJSON)
		}},
		{"session of B bound to A's bot", func() error {
			return execAs(api, `INSERT INTO sessions (id, owner_id, bot_id, title, state, revision)
				VALUES ($1, $2, $3, 'x', 'active', 1)`, id(), b.ID, a.Bot)
		}},
		{"context_item of B on A's artifact", func() error {
			return execAs(worker, insertItemSQL, id(), b.ID, b.Run, a.Artifact, a.BlobDigest)
		}},
		{"context_item of B with A's run", func() error {
			return execAs(worker, insertItemSQL, id(), b.ID, a.Run, b.Artifact, b.BlobDigest)
		}},
		{"context_item with digest not matching artifact", func() error {
			return execAs(worker, insertItemSQL, id(), b.ID, b.Run, b.Artifact, a.BlobDigest)
		}},
		{"provenance edge B -> A item", func() error {
			return execAs(worker, `INSERT INTO provenance_edges (owner_id, parent_id, child_id, transform)
				VALUES ($1, $2, $3, 'summarize')`, b.ID, b.Item, a.Item)
		}},
		{"bot_revision of B with A's persona", func() error {
			return execAs(api, `INSERT INTO bot_revisions (id, owner_id, bot_id, revision, persona_ref, data_scope)
				VALUES ($1, $2, $3, 2, $4, '{}')`, id(), b.ID, b.Bot, a.Artifact)
		}},
		{"bot_revision of B for A's bot", func() error {
			return execAs(api, `INSERT INTO bot_revisions (id, owner_id, bot_id, revision, persona_ref, data_scope)
				VALUES ($1, $2, $3, 2, $4, '{}')`, id(), b.ID, a.Bot, b.Artifact)
		}},
		{"artifact_ref of B on A's artifact", func() error {
			return execAs(api, `INSERT INTO artifact_refs (id, owner_id, artifact_id, subject_type, subject_id, purpose)
				VALUES ($1, $2, $3, 'run', $4, 'output')`, id(), b.ID, a.Artifact, b.Run)
		}},
		{"artifact of B produced by A's run", func() error {
			return execAs(worker, `INSERT INTO artifacts (id, owner_id, blob_digest, run_id, media_type, display_name, labels,
				access_scope, state, revision) VALUES ($1, $2, $3, $4, 'text/plain', 'x', $5, '{}', 'active', 1)`,
				id(), b.ID, b.BlobDigest, a.Run, labelsJSON)
		}},
		{"policy_revision of B with A's policy body", func() error {
			return execAs(api, `INSERT INTO policy_revisions (id, owner_id, version, digest, policy_ref, state)
				VALUES ($1, $2, 2, $3, $4, 'draft')`, id(), b.ID, digest("x"), a.Artifact)
		}},
		{"policy_decision of B on A's run", func() error {
			return execAs(worker, `INSERT INTO policy_decisions (id, owner_id, run_id, effect, reason_code, policy_revision, correlation_id)
				VALUES ($1, $2, $3, 'deny', 'test', 1, $4)`, id(), b.ID, a.Run, id())
		}},
		{"run_step of B on A's run", func() error {
			return execAs(worker, `INSERT INTO run_steps (id, owner_id, run_id, step_no, status, attempt_generation)
				VALUES ($1, $2, $3, 2, 'pending', 1)`, id(), b.ID, a.Run)
		}},
		{"context_snapshot of B on A's step", func() error {
			return execAs(worker, `INSERT INTO context_snapshots (id, owner_id, run_id, step_no, attempt_generation, item_refs,
				labels, token_estimate, digest) VALUES ($1, $2, $3, 1, 1, '[]', $4, 0, $5)`, id(), b.ID, a.Run, labelsJSON, digest("s"))
		}},
		{"release_grant of B on A's artifact", func() error {
			return execAs(api, `INSERT INTO release_grants (id, owner_id, input_ref, digest, sink_kind, target_id, purpose,
				max_label, policy_revision, expires_at, revision) VALUES ($1, $2, $3, $4, 'email', $5, 'reply', 'personal', 1,
				now() + interval '1 hour', 1)`, id(), b.ID, a.Artifact, a.BlobDigest, id())
		}},
		{"passkey of B for A's user", func() error {
			return execAs(api, `INSERT INTO passkeys (id, owner_id, user_id, credential_id, public_key, sign_count,
				backup_eligible, backup_state, transports, label) VALUES ($1, $2, $3, $4, '\x01', 0, false, false, '[]', 'k')`,
				id(), b.ID, a.ID, digest(id())[:16])
		}},
		{"auth_session of B for A's user", func() error {
			return execAs(api, `INSERT INTO auth_sessions (id, owner_id, user_id, token_hash, csrf_binding, auth_method,
				uv_verified, auth_time, expires_at, last_seen_at) VALUES ($1, $2, $3, $4, $5, 'passkey', true, now(),
				now() + interval '1 hour', now())`, id(), b.ID, a.ID, digest(id()), digest(id()))
		}},
	}
	for _, c := range cases {
		wantState(t, c.conn(), "23503", c.name)
	}

	// Positive controls with the same statements and same-owner references.
	r := id()
	mustExec(t, api, insertRunSQL, r, b.ID, b.Session, b.Bot, r, "wf-"+r, labelsJSON, int64(1))
	mustExec(t, worker, `INSERT INTO provenance_edges (owner_id, parent_id, child_id, transform)
		VALUES ($1, $2, $3, 'summarize')`, b.ID, b.Item, mustItem(t, d, b))
	mustExec(t, api, `INSERT INTO release_grants (id, owner_id, input_ref, digest, sink_kind, target_id, purpose,
		max_label, policy_revision, expires_at, revision) VALUES ($1, $2, $3, $4, 'email', $5, 'reply', 'personal', 1,
		now() + interval '1 hour', 1)`, id(), b.ID, b.Artifact, b.BlobDigest, id())
}

// mustItem inserts a second context item for o and returns its ID.
func mustItem(t *testing.T, d *testDB, o owner) string {
	t.Helper()
	i := id()
	mustExec(t, d.conn("pa_worker"), insertItemSQL, i, o.ID, o.Run, o.Artifact, o.BlobDigest)
	return i
}

// TestAUD01_T1_NegativeConstraints: zero/invalid IDs, unknown enums, bad
// digests, revision 0 and label/authority inconsistencies are rejected by
// CHECK/domain constraints (SQLSTATE 23514).
func TestAUD01_T1_NegativeConstraints(t *testing.T) {
	d := newDB(t, 0)
	o := seedOwner(t, d)
	api, worker, adm := d.conn("pa_api"), d.conn("pa_worker"), d.admin()
	userSQL := `INSERT INTO users (id, owner_id, display_name, timezone, state, revision) VALUES ($1, $1, 'n', 'UTC', $2, $3)`
	artSQL := `INSERT INTO artifacts (id, owner_id, blob_digest, media_type, display_name, labels, access_scope, state, revision)
		VALUES ($1, $2, $3, 'text/plain', 'x', $4, '{}', 'active', 1)`
	itemSQL := `INSERT INTO context_items (id, owner_id, run_id, kind, artifact_id, digest, integrity, confidentiality,
		residency, tainted, authority, source_revision, label_version) VALUES ($1, $2, $3, 'tool_output', $4, $5, $6, 'personal',
		'hosted_allowed', $7, $8, 1, 1)`

	cases := []struct {
		name string
		err  error
	}{
		{"zero uuid", execAs(api, userSQL, "00000000-0000-0000-0000-000000000000", "active", 1)},
		{"uuid v1", execAs(api, userSQL, "6ba7b810-9dad-11d1-80b4-00c04fd430c8", "active", 1)},
		{"uuid wrong variant", execAs(api, userSQL, "6ba7b810-9dad-41d1-c0b4-00c04fd430c8", "active", 1)},
		{"bad users.state enum", execAs(api, userSQL, id(), "admin", 1)},
		{"revision 0", execAs(api, userSQL, id(), "active", 0)},
		{"digest length 31", execAs(api, `INSERT INTO artifact_blobs (digest, size_bytes, storage_key, state)
			VALUES ($1, 1, 'k31', 'quarantine')`, make([]byte, 31))},
		{"zero digest", execAs(api, `INSERT INTO artifact_blobs (digest, size_bytes, storage_key, state)
			VALUES ($1, 1, 'k0', 'quarantine')`, make([]byte, 32))},
		{"ready blob without verification", execAs(api, `INSERT INTO artifact_blobs (digest, size_bytes, storage_key, state)
			VALUES ($1, 1, 'kr', 'ready')`, digest("unverified"))},
		{"labels unknown integrity", execAs(api, artSQL, id(), o.ID, o.BlobDigest,
			`{"integrity":"trusted","confidentiality":"public","residency":"local_only","source_ids":[],"tainted":false}`)},
		{"labels missing residency", execAs(api, artSQL, id(), o.ID, o.BlobDigest,
			`{"integrity":"derived","confidentiality":"public","source_ids":[],"tainted":false}`)},
		{"labels extra key", execAs(api, artSQL, id(), o.ID, o.BlobDigest,
			`{"integrity":"derived","confidentiality":"public","residency":"local_only","source_ids":[],"tainted":false,"admin":true}`)},
		{"labels untrusted not tainted", execAs(api, artSQL, id(), o.ID, o.BlobDigest,
			`{"integrity":"untrusted","confidentiality":"public","residency":"local_only","source_ids":[],"tainted":false}`)},
		{"context_item unknown integrity", execAs(worker, itemSQL, id(), o.ID, o.Run, o.Artifact, o.BlobDigest, "trusted", false, "data")},
		{"context_item unknown authority", execAs(worker, itemSQL, id(), o.ID, o.Run, o.Artifact, o.BlobDigest, "derived", false, "admin")},
		{"context_item untrusted untainted", execAs(worker, itemSQL, id(), o.ID, o.Run, o.Artifact, o.BlobDigest, "untrusted", false, "data")},
		{"tainted item with instruction authority", execAs(worker, itemSQL, id(), o.ID, o.Run, o.Artifact, o.BlobDigest, "owner_confirmed", true, "owner_instruction")},
		{"derived item with policy authority", execAs(worker, itemSQL, id(), o.ID, o.Run, o.Artifact, o.BlobDigest, "derived", false, "policy")},
		{"provenance self loop", execAs(worker, `INSERT INTO provenance_edges (owner_id, parent_id, child_id, transform)
			VALUES ($1, $2, $2, 'copy')`, o.ID, o.Item)},
		{"run_step step_no 0", execAs(worker, `INSERT INTO run_steps (id, owner_id, run_id, step_no, status, attempt_generation)
			VALUES ($1, $2, $3, 0, 'pending', 1)`, id(), o.ID, o.Run)},
		{"run unknown status", execAs(api, `UPDATE runs SET status = 'bogus' WHERE id = $1`, o.Run)},
		{"policy_decision allow without policy", execAs(worker, `INSERT INTO policy_decisions (id, owner_id, effect, reason_code, correlation_id)
			VALUES ($1, $2, 'allow', 'no_policy', $3)`, id(), o.ID, id())},
		{"policy_decision unknown effect", execAs(worker, `INSERT INTO policy_decisions (id, owner_id, effect, reason_code, policy_revision, correlation_id)
			VALUES ($1, $2, 'permit', 'x', 1, $3)`, id(), o.ID, id())},
		{"auth_session unknown method", execAs(api, `INSERT INTO auth_sessions (id, owner_id, user_id, token_hash, csrf_binding,
			auth_method, uv_verified, auth_time, expires_at, last_seen_at) VALUES ($1, $2, $2, $3, $4, 'password', false, now(),
			now() + interval '1 hour', now())`, id(), o.ID, digest(id()), digest(id()))},
		{"release grant of restricted data", execAs(api, `INSERT INTO release_grants (id, owner_id, input_ref, digest, sink_kind,
			target_id, purpose, max_label, policy_revision, expires_at, revision) VALUES ($1, $2, $3, $4, 'email', $5, 'reply',
			'restricted', 1, now() + interval '1 hour', 1)`, id(), o.ID, o.Artifact, o.BlobDigest, id())},
		{"system_state halted with mutations", execAs(adm, `UPDATE system_state SET mutation_enabled = true, revision = revision + 1`)},
		{"second system_state row", execAs(adm, `INSERT INTO system_state (singleton, halted, halt_generation, restore_epoch, revision, reason_code)
			VALUES (false, true, 0, 0, 1, 'x')`)},
		{"restore epoch 0", execAs(adm, `INSERT INTO restore_epochs (epoch, previous_epoch, witness_ref, source_manifest_digest, mode)
			VALUES (0, 0, $1, $2, 'isolated')`, id(), digest("m"))},
		{"unapproved mutation_enabled restore", execAs(adm, `INSERT INTO restore_epochs (epoch, previous_epoch, witness_ref, source_manifest_digest, mode)
			VALUES (1, 0, $1, $2, 'mutation_enabled')`, id(), digest("m"))},
	}
	for _, c := range cases {
		wantState(t, c.err, "23514", c.name)
	}
	// Second primary bot and duplicate names are unique violations.
	wantState(t, execAs(api, `INSERT INTO bots (id, owner_id, name, is_primary, state, revision)
		VALUES ($1, $2, 'other', true, 'disabled', 1)`, id(), o.ID), "23505", "second primary bot")
	wantState(t, execAs(api, `INSERT INTO bots (id, owner_id, name, state, revision)
		VALUES ($1, $2, 'primary', 'disabled', 1)`, id(), o.ID), "23505", "duplicate bot name")
	// An active bot must have a revision that exists (deferred FK at commit).
	wantState(t, execAs(api, `INSERT INTO bots (id, owner_id, name, active_revision, state, revision)
		VALUES ($1, $2, 'ghost', 7, 'active', 1)`, id(), o.ID), "23503", "bot with missing active revision")
}

// TestPA01_A03_OneActivePolicyRevision: a second active revision for the
// same owner is a unique violation, and concurrent CAS activations of two
// different drafts leave exactly one active revision.
func TestPA01_A03_OneActivePolicyRevision(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	o := seedOwner(t, d)
	api := d.conn("pa_api")
	wantState(t, execAs(api, `INSERT INTO policy_revisions (id, owner_id, version, digest, policy_ref, state, activated_at)
		VALUES ($1, $2, 2, $3, $4, 'active', now())`, id(), o.ID, digest("p2"), o.Artifact), "23505", "second active policy")

	// Retire the seeded active revision, then race two drafts.
	mustExec(t, api, `UPDATE policy_revisions SET state = 'retired', retired_at = now() WHERE id = $1`, o.Policy)
	drafts := []string{id(), id()}
	for i, p := range drafts {
		mustExec(t, api, `INSERT INTO policy_revisions (id, owner_id, version, digest, policy_ref, state)
			VALUES ($1, $2, $3, $4, $5, 'draft')`, p, o.ID, int64(10+i), digest(p), o.Artifact)
	}
	const activate = `UPDATE policy_revisions SET state = 'active', activated_at = now()
		WHERE owner_id = $1 AND id = $2 AND state = 'draft'
		  AND NOT EXISTS (SELECT 1 FROM policy_revisions WHERE owner_id = $1 AND state = 'active')`
	conns := []*pgx.Conn{d.conn("pa_api"), d.conn("pa_api")}
	for round := 0; round < 20; round++ {
		// Reset: retire whatever won the previous round and add two fresh drafts.
		if round > 0 {
			mustExec(t, api, `UPDATE policy_revisions SET state = 'retired', retired_at = now()
				WHERE owner_id = $1 AND state = 'active'`, o.ID)
			drafts = []string{id(), id()}
			for i, p := range drafts {
				mustExec(t, api, `INSERT INTO policy_revisions (id, owner_id, version, digest, policy_ref, state)
					VALUES ($1, $2, $3, $4, $5, 'draft')`, p, o.ID, int64(100+round*2+i), digest(p), o.Artifact)
			}
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		results := make([]error, 2)
		affected := make([]int64, 2)
		for i := range drafts {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				tag, err := conns[i].Exec(ctx, activate, o.ID, drafts[i])
				results[i], affected[i] = err, tag.RowsAffected()
			}(i)
		}
		close(start)
		wg.Wait()
		won := 0
		for i := range drafts {
			switch {
			case results[i] == nil && affected[i] == 1:
				won++
			case results[i] == nil && affected[i] == 0, sqlstate(results[i]) == "23505":
				// lost the CAS (saw the winner) or lost on the partial unique index
			default:
				t.Fatalf("round %d activation %d: unexpected %v", round, i, results[i])
			}
		}
		var active int
		if err := api.QueryRow(ctx, `SELECT count(*) FROM policy_revisions WHERE owner_id = $1 AND state = 'active'`, o.ID).Scan(&active); err != nil {
			t.Fatal(err)
		}
		if won != 1 || active != 1 {
			t.Fatalf("round %d: %d activations won, %d active; want exactly 1", round, won, active)
		}
	}
	// Retired revisions cannot be reactivated; bodies are immutable.
	wantState(t, execAs(api, `UPDATE policy_revisions SET state = 'active' WHERE id = $1`, o.Policy), "23000", "reactivate retired")
	wantState(t, execAs(api, `UPDATE policy_revisions SET digest = $2 WHERE id = $1`, o.Policy, digest("new")), "42501", "api body edit")
	wantState(t, execAs(d.admin(), `UPDATE policy_revisions SET digest = $2 WHERE id = $1`, o.Policy, digest("new")), "23000", "admin body edit")
}

// TestPA01_A01_DBEnumParity: every DB enum domain and the permanent gate
// CHECK list equal the internal/contracts value sets exactly.
func TestPA01_A01_DBEnumParity(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	strs := func(in any) []string {
		var out []string
		switch v := in.(type) {
		case []contracts.Integrity:
			for _, x := range v {
				out = append(out, string(x))
			}
		case []contracts.Confidentiality:
			for _, x := range v {
				out = append(out, string(x))
			}
		case []contracts.Residency:
			for _, x := range v {
				out = append(out, string(x))
			}
		case []contracts.Authority:
			for _, x := range v {
				out = append(out, string(x))
			}
		case []contracts.Effect:
			for _, x := range v {
				out = append(out, string(x))
			}
		case []contracts.AuthMethod:
			for _, x := range v {
				out = append(out, string(x))
			}
		case []string:
			out = slices.Clone(v)
		}
		slices.Sort(out)
		return out
	}
	want := map[string][]string{
		"pa_enum_integrity":       strs(contracts.AllIntegrity()),
		"pa_enum_confidentiality": strs(contracts.AllConfidentiality()),
		"pa_enum_residency":       strs(contracts.AllResidency()),
		"pa_enum_authority":       strs(contracts.AllAuthority()),
		"pa_enum_effect":          strs(contracts.AllEffects()),
		"pa_enum_auth_method":     strs(contracts.AllAuthMethods()),
	}
	lit := regexp.MustCompile(`'([^']*)'::text`)
	literals := func(def string) []string {
		var out []string
		for _, m := range lit.FindAllStringSubmatch(def, -1) {
			out = append(out, m[1])
		}
		slices.Sort(out)
		return out
	}
	rows, err := d.admin().Query(ctx, `SELECT t.typname, pg_get_constraintdef(c.oid) FROM pg_type t
		JOIN pg_constraint c ON c.contypid = t.oid WHERE t.typnamespace = 'pa'::regnamespace AND t.typname LIKE 'pa_enum_%'`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for rows.Next() {
		var n, def string
		if err := rows.Scan(&n, &def); err != nil {
			t.Fatal(err)
		}
		got[n] = literals(def)
	}
	if len(got) != len(want) {
		t.Errorf("DB enum domains = %v, want keys of %v", got, want)
	}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("%s: DB %v != Go %v", k, got[k], w)
		}
	}
	var gateDef string
	if err := d.admin().QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conname = 'feature_gates_permanently_disabled'`).Scan(&gateDef); err != nil {
		t.Fatal(err)
	}
	if g, w := literals(gateDef), strs(contracts.PermanentlyDisabledGates()); !slices.Equal(g, w) {
		t.Errorf("permanent gates: DB %v != Go %v", g, w)
	}
}

// TestPA01_A01_DBIdentifierParity: the DB pa_id/pa_digest domains accept
// exactly what contracts.UUID.Validate/Digest.Validate accept, and a
// Go-encoded LabelEnvelope passes the DB label check iff Validate passes
// (modulo per-element source ID checks done by the decoder).
func TestPA01_A01_DBIdentifierParity(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	c := d.conn("pa_worker")
	check := func(sql string, arg any) bool {
		var ok bool
		err := c.QueryRow(ctx, sql, arg).Scan(&ok)
		return err == nil && ok
	}
	for i := 0; i < 300; i++ {
		var u contracts.UUID
		_, _ = rand.Read(u[:])
		switch i % 4 { // bias towards valid-looking values
		case 1:
			u = contracts.NewV4()
		case 2:
			u = contracts.NewV7()
		case 3:
			u[6] = u[6]&0x0f | 0x40
		}
		goOK := u.Validate() == nil
		if dbOK := check(`SELECT $1::uuid::pa_id IS NOT NULL`, u.String()); dbOK != goOK {
			t.Fatalf("uuid %s: DB accepts=%t Go accepts=%t", u, dbOK, goOK)
		}
	}
	for _, b := range [][]byte{make([]byte, 32), make([]byte, 31), make([]byte, 33), digest("x")} {
		var dg contracts.Digest
		goOK := len(b) == 32 && copy(dg[:], b) == 32 && dg.Validate() == nil
		if dbOK := check(`SELECT $1::bytea::pa_digest IS NOT NULL`, b); dbOK != goOK {
			t.Fatalf("digest len %d: DB=%t Go=%t", len(b), dbOK, goOK)
		}
	}
	src := []contracts.UUID{contracts.NewV7()}
	for _, l := range []contracts.LabelEnvelope{
		{Integrity: contracts.IntegrityOwnerConfirmed, Confidentiality: contracts.ConfidentialityPersonal, Residency: contracts.ResidencyHostedAllowed},
		{Integrity: contracts.IntegrityUntrusted, Confidentiality: contracts.ConfidentialityRestricted, Residency: contracts.ResidencyLocalOnly, Tainted: true, SourceIDs: src},
		{Integrity: contracts.IntegrityUntrusted, Confidentiality: contracts.ConfidentialityPublic, Residency: contracts.ResidencyLocalOnly},
		{Integrity: "bogus", Confidentiality: contracts.ConfidentialityPublic, Residency: contracts.ResidencyLocalOnly},
	} {
		raw, err := json.Marshal(l)
		goOK := err == nil && l.Validate() == nil
		if err != nil {
			raw, _ = json.Marshal(map[string]any{"integrity": string(l.Integrity), "confidentiality": string(l.Confidentiality),
				"residency": string(l.Residency), "source_ids": nil, "tainted": l.Tainted})
		}
		if dbOK := check(`SELECT pa_labels_valid($1::jsonb)`, string(raw)); dbOK != goOK {
			t.Errorf("labels %s: DB=%t Go=%t", raw, dbOK, goOK)
		}
	}
}

// TestPA01_PermanentGatesCannotBeEnabled: the permanently-false gates
// cannot be enabled even by a superuser with full evidence fields; ordinary
// gates default to disabled and need evidence to enable.
func TestPA01_PermanentGatesCannotBeEnabled(t *testing.T) {
	d := newDB(t, 0)
	adm := d.admin()
	for _, g := range contracts.PermanentlyDisabledGates() {
		wantState(t, execAs(adm, `INSERT INTO feature_gates (key, enabled, evidence_ref, policy_revision, build_digest, revision)
			VALUES ($1, true, $2, 1, $3, 1)`, g, id(), digest(g)), "23514", "enable "+g)
		mustExec(t, adm, `INSERT INTO feature_gates (key, revision) VALUES ($1, 1)`, g)
		wantState(t, execAs(adm, `UPDATE feature_gates SET enabled = true, evidence_ref = $2, policy_revision = 1,
			build_digest = $3, revision = 2 WHERE key = $1`, g, id(), digest(g)), "23514", "update-enable "+g)
	}
	mustExec(t, adm, `INSERT INTO feature_gates (key, revision) VALUES ('g2_public_retrieval', 1)`)
	var enabled bool
	if err := adm.QueryRow(context.Background(), `SELECT enabled FROM feature_gates WHERE key = 'g2_public_retrieval'`).Scan(&enabled); err != nil || enabled {
		t.Fatalf("new gate enabled=%t err=%v, want default false", enabled, err)
	}
	wantState(t, execAs(adm, `UPDATE feature_gates SET enabled = true, revision = 2 WHERE key = 'g2_public_retrieval'`),
		"23514", "enable without evidence")
	// Runtime roles cannot touch gates at all in this slice.
	wantState(t, execAs(d.conn("pa_api"), `UPDATE feature_gates SET revision = 2 WHERE key = 'g2_public_retrieval'`), "42501", "api gate update")
	wantState(t, execAs(d.conn("pa_worker"), `INSERT INTO feature_gates (key, revision) VALUES ('x', 1)`), "42501", "worker gate insert")
}

// TestPA20_InitialFenceHalted: the singleton system_state starts halted
// with mutations disabled and a valid contracts fence; generations are
// monotonic and the row cannot be deleted or duplicated.
func TestPA20_InitialFenceHalted(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	var s contracts.SystemState
	var reason string
	if err := d.conn("pa_worker").QueryRow(ctx, `SELECT halted, mutation_enabled, halt_generation, restore_epoch, revision, reason_code
		FROM system_state`).Scan(&s.Halted, &s.MutationEnabled, &s.HaltGeneration, &s.RestoreEpoch, &s.Revision, &reason); err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatalf("initial system_state %+v invalid: %v", s, err)
	}
	if !s.Halted || s.MutationEnabled || s.Fence() != (contracts.Fence{}) || s.Revision != 1 || reason != "initial_install" {
		t.Fatalf("initial system_state = %+v reason %s, want halted, mutations disabled, fence {0,0}, revision 1", s, reason)
	}
	sup := d.conn("pa_supervisor")
	mustExec(t, sup, `UPDATE system_state SET halt_generation = 1, revision = 2, reason_code = 'test_halt'`)
	wantState(t, execAs(sup, `UPDATE system_state SET halt_generation = 0, revision = 3`), "23000", "halt generation rollback")
	wantState(t, execAs(sup, `UPDATE system_state SET reason_code = 'x', revision = 2`), "23000", "revision not advanced")
	wantState(t, execAs(sup, `DELETE FROM system_state`), "42501", "supervisor delete")
	wantState(t, execAs(d.conn("pa_api"), `UPDATE system_state SET halted = false, revision = 3`), "42501", "api resume")
	wantState(t, execAs(d.admin(), `DELETE FROM system_state`), "23000", "admin delete")
}
