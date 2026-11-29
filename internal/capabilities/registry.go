package capabilities

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/dipjyotimetia/personal-agent-os/internal/canonical"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

// Deny reasons from Resolve (safe codes; policy_decisions.reason_code).
const (
	ReasonUnknownCapability = "unknown_capability"
	ReasonDisabled          = "capability_disabled"
	ReasonUnreviewed        = "manifest_unreviewed"
	ReasonDrift             = "manifest_drift"
	ReasonScopeInvalid      = "capability_scope_invalid"
)

var (
	errOwner    = contracts.NewError(contracts.CodeUnauthenticated, "owner authentication required")
	errInvalid  = contracts.NewError(contracts.CodeInvalid, "invalid capability request")
	errNotFound = contracts.NewError(contracts.CodeNotFound, "capability not found")
)

func requireOwner(auth contracts.AuthContext) (contracts.UUID, error) {
	if auth.Validate() != nil || auth.Principal.Role != contracts.RoleOwner {
		return contracts.UUID{}, errOwner
	}
	return auth.Principal.OwnerID, nil
}

// schemaLabels are the labels of locally authored schema documents.
var schemaLabels = contracts.LabelEnvelope{Integrity: contracts.IntegritySystemControlled,
	Confidentiality: contracts.ConfidentialityPublic, Residency: contracts.ResidencyHostedAllowed}

func insertSchemaArtifact(ctx context.Context, tx store.DBTX, owner contracts.UUID, doc map[string]any) (contracts.UUID, error) {
	b, err := canonical.Marshal(doc)
	if err != nil {
		return contracts.UUID{}, ErrInvalidDefinition
	}
	d := contracts.SHA256(b)
	lj, _ := json.Marshal(schemaLabels)
	// G0: bytes are not stored (no PA-17 blob store); the blob row records
	// digest/size only and stays in quarantine (same as the runtime).
	if _, err := tx.Exec(ctx, `INSERT INTO artifact_blobs (digest, size_bytes, storage_key, state)
		VALUES ($1, $2, $3, 'quarantine') ON CONFLICT DO NOTHING`, d[:], len(b), "sha256/"+hex.EncodeToString(d[:])); err != nil {
		return contracts.UUID{}, err
	}
	id := contracts.NewV7()
	if _, err := tx.Exec(ctx, `INSERT INTO artifacts (id, owner_id, blob_digest, media_type, display_name, labels,
		access_scope, state, revision) VALUES ($1, $2, $3, 'application/vnd.pa.capability-schema+json', 'capability-schema',
		$4, '{}', 'active', 1)`, id.String(), owner.String(), d[:], lj); err != nil {
		return contracts.UUID{}, err
	}
	return id, nil
}

// Register records def as a new disabled manifest revision (version 1) for
// the authenticated owner. db must belong to pa_api. Registration is owner
// local configuration of a locally reviewed definition; it grants nothing
// until reviewed, enabled and bound to a bot.
func Register(ctx context.Context, db store.Beginner, auth contracts.AuthContext, def Definition) (Manifest, error) {
	owner, err := requireOwner(auth)
	if err != nil {
		return Manifest{}, err
	}
	if def.Validate() != nil {
		return Manifest{}, errInvalid
	}
	sd, err := SchemaDigest(def.Input, def.Result)
	if err != nil {
		return Manifest{}, errInvalid
	}
	m := Manifest{ID: contracts.NewV7(), OwnerID: owner, Version: 1, Operation: def.Operation, SchemaDigest: sd,
		SideEffect: def.SideEffect, RetryClass: def.RetryClass, ApprovalFloor: def.ApprovalFloor,
		Targets: append([]contracts.Target(nil), def.Targets...), Limits: def.Limits, AdapterVersion: def.AdapterVersion}
	err = store.InTx(ctx, db, func(tx store.DBTX) error {
		var err error
		if m.InputSchemaRef, err = insertSchemaArtifact(ctx, tx, owner, def.Input.Document()); err != nil {
			return err
		}
		if m.ResultSchemaRef, err = insertSchemaArtifact(ctx, tx, owner, def.Result.Document()); err != nil {
			return err
		}
		if m.ManifestDigest, err = m.ComputeDigest(); err != nil {
			return err
		}
		targets, _ := json.Marshal(m.Targets)
		limits, _ := json.Marshal(m.Limits)
		_, err = tx.Exec(ctx, `INSERT INTO capability_manifests (id, version, owner_id, operation, input_schema_ref,
			result_schema_ref, schema_digest, manifest_digest, side_effect, retry_class, approval_floor, allowed_targets,
			limits, adapter_version, enabled) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, false)`,
			m.ID.String(), m.Version, owner.String(), m.Operation, m.InputSchemaRef.String(), m.ResultSchemaRef.String(),
			m.SchemaDigest[:], m.ManifestDigest[:], string(m.SideEffect), string(m.RetryClass), string(m.ApprovalFloor),
			targets, limits, m.AdapterVersion)
		return err
	})
	if err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Review records the owner's review decision of the exact manifest digest
// the reviewer inspected. A mismatching digest is rejected by the DB.
func Review(ctx context.Context, db store.DBTX, auth contracts.AuthContext, capID contracts.UUID, version int64,
	digest contracts.Digest, approve bool) error {
	owner, err := requireOwner(auth)
	if err != nil {
		return err
	}
	if capID.Validate() != nil || version < 1 || digest.Validate() != nil {
		return errInvalid
	}
	decision := "rejected"
	if approve {
		decision = "approved"
	}
	_, err = db.Exec(ctx, `INSERT INTO manifest_reviews (id, owner_id, capability_id, version, reviewer_id, decision, digest)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, contracts.NewV7().String(), owner.String(), capID.String(), version,
		auth.Principal.SubjectID.String(), decision, digest[:])
	return err
}

// SetEnabled enables or disables a manifest revision. Enabling requires an
// approved review of the exact digest (DB trigger).
func SetEnabled(ctx context.Context, db store.DBTX, auth contracts.AuthContext, capID contracts.UUID, version int64, enabled bool) error {
	owner, err := requireOwner(auth)
	if err != nil {
		return err
	}
	tag, err := db.Exec(ctx, `UPDATE capability_manifests SET enabled = $4 WHERE owner_id = $1 AND id = $2 AND version = $3`,
		owner.String(), capID.String(), version, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errNotFound
	}
	return nil
}

// Bind allows bot to propose capability revision version within scope.
func Bind(ctx context.Context, db store.DBTX, auth contracts.AuthContext, botID, capID contracts.UUID, version int64, scope contracts.Scope) error {
	owner, err := requireOwner(auth)
	if err != nil {
		return err
	}
	if botID.Validate() != nil || capID.Validate() != nil || version < 1 || scope.IsEmpty() || scope.OwnerID != owner ||
		!scope.HasCapability(capID) {
		return errInvalid
	}
	sj, err := json.Marshal(scope)
	if err != nil {
		return errInvalid
	}
	_, err = db.Exec(ctx, `INSERT INTO bot_capabilities (owner_id, bot_id, capability_id, version, scope, revision)
		VALUES ($1, $2, $3, $4, $5, 1)
		ON CONFLICT (bot_id, capability_id) DO UPDATE SET version = EXCLUDED.version, scope = EXCLUDED.scope,
			revision = bot_capabilities.revision + 1, updated_at = now()
		WHERE bot_capabilities.owner_id = EXCLUDED.owner_id`, owner.String(), botID.String(), capID.String(), version, sj)
	return err
}

// Resolved is a capability usable by the broker for one bot.
type Resolved struct {
	Manifest   Manifest
	Definition Definition
	Scope      contracts.Scope
}

// ErrDenied carries the safe deny reason of Resolve.
type ErrDenied struct{ Reason string }

func (e *ErrDenied) Error() string { return "capabilities: denied: " + e.Reason }

// Resolve loads the bot's bound manifest revision for capID and verifies it
// is enabled, its latest review approves its exact digest, the stored row
// recomputes to that digest and it equals the locally reviewed catalog
// definition. Any failure is *ErrDenied (deny-first); DB errors are
// returned as-is (callers fail closed). db may be the caller's transaction
// (broker role).
func Resolve(ctx context.Context, db store.DBTX, cat Catalog, owner, botID, capID contracts.UUID) (Resolved, error) {
	if owner.Validate() != nil || botID.Validate() != nil || capID.Validate() != nil {
		return Resolved{}, &ErrDenied{Reason: ReasonUnknownCapability}
	}
	var (
		m                         Manifest
		id, ownerS, inRef, resRef string
		account                   *string
		schemaD, manD             []byte
		side, retry, floor        string
		targets, limits, scope    []byte
		reviewDecision            *string
		reviewDigest              []byte
	)
	err := db.QueryRow(ctx, `SELECT m.id, m.version, m.owner_id, m.operation, m.input_schema_ref, m.result_schema_ref,
			m.schema_digest, m.manifest_digest, m.account_id, m.side_effect, m.retry_class, m.approval_floor,
			m.allowed_targets, m.limits, m.adapter_version, m.enabled, b.scope, r.decision, r.digest
		FROM bot_capabilities b
		JOIN capability_manifests m ON m.owner_id = b.owner_id AND m.id = b.capability_id AND m.version = b.version
		LEFT JOIN LATERAL (SELECT decision, digest FROM manifest_reviews x
			WHERE x.owner_id = m.owner_id AND x.capability_id = m.id AND x.version = m.version
			ORDER BY x.reviewed_at DESC, x.id DESC LIMIT 1) r ON true
		WHERE b.owner_id = $1 AND b.bot_id = $2 AND b.capability_id = $3`, owner.String(), botID.String(), capID.String()).
		Scan(&id, &m.Version, &ownerS, &m.Operation, &inRef, &resRef, &schemaD, &manD, &account, &side, &retry, &floor,
			&targets, &limits, &m.AdapterVersion, &m.Enabled, &scope, &reviewDecision, &reviewDigest)
	if store.IsNoRows(err) {
		return Resolved{}, &ErrDenied{Reason: ReasonUnknownCapability}
	}
	if err != nil {
		return Resolved{}, err
	}
	drift := func() (Resolved, error) { return Resolved{}, &ErrDenied{Reason: ReasonDrift} }
	var perr error
	if m.ID, perr = contracts.ParseUUID(id); perr != nil {
		return drift()
	}
	if m.OwnerID, perr = contracts.ParseUUID(ownerS); perr != nil || m.OwnerID != owner {
		return drift()
	}
	if m.InputSchemaRef, perr = contracts.ParseUUID(inRef); perr != nil {
		return drift()
	}
	if m.ResultSchemaRef, perr = contracts.ParseUUID(resRef); perr != nil {
		return drift()
	}
	if account != nil {
		a, err := contracts.ParseUUID(*account)
		if err != nil {
			return drift()
		}
		m.AccountID = &a
	}
	if len(schemaD) != 32 || len(manD) != 32 {
		return drift()
	}
	m.SchemaDigest, m.ManifestDigest = contracts.Digest(schemaD), contracts.Digest(manD)
	m.SideEffect, m.RetryClass, m.ApprovalFloor = SideEffect(side), RetryClass(retry), ApprovalFloor(floor)
	if json.Unmarshal(targets, &m.Targets) != nil || json.Unmarshal(limits, &m.Limits) != nil {
		return drift()
	}
	if !m.Enabled {
		return Resolved{}, &ErrDenied{Reason: ReasonDisabled}
	}
	if reviewDecision == nil || *reviewDecision != "approved" || len(reviewDigest) != 32 ||
		contracts.Digest(reviewDigest) != m.ManifestDigest {
		return Resolved{}, &ErrDenied{Reason: ReasonUnreviewed}
	}
	if d, err := m.ComputeDigest(); err != nil || d != m.ManifestDigest {
		return drift()
	}
	def, ok := cat[m.Operation]
	if !ok || def.Validate() != nil || !m.matchesDefinition(def) {
		return drift()
	}
	var sc contracts.Scope
	if json.Unmarshal(scope, &sc) != nil || sc.IsEmpty() || sc.OwnerID != owner || !sc.HasCapability(capID) {
		return Resolved{}, &ErrDenied{Reason: ReasonScopeInvalid}
	}
	return Resolved{Manifest: m, Definition: def, Scope: sc}, nil
}

// IsDenied reports whether err is a Resolve denial and returns its reason.
func IsDenied(err error) (string, bool) {
	var d *ErrDenied
	if errors.As(err, &d) {
		return d.Reason, true
	}
	return "", false
}
