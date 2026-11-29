// Package actionledger is the PA-06 action ledger: immutable canonical
// actions keyed by (run, step, ordinal), the authoritative state machine,
// the atomic claim (fence -> action -> approval -> lease/attempt -> audit
// head/outbox in one transaction, committed before any network I/O),
// attempt outcomes that require evidence, unknown outcomes and the
// stale-attempt watchdog. It never performs external I/O and never retries
// an external effect (retry is disabled: actions_retry_disabled).
package actionledger

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/canonical"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// EncodingVersion is actions.canonical_encoding_version.
const EncodingVersion = canonical.Version

// MaxCanonicalBytes bounds the stored canonical encoding (DB CHECK 64 KiB).
const MaxCanonicalBytes = 64 << 10

// ActionKey is the stable logical action key (PA-06).
type ActionKey struct {
	RunID   contracts.UUID `json:"run_id"`
	StepNo  int32          `json:"step_no"`
	Ordinal int            `json:"ordinal"`
}

// Validate checks structure (ordinal 0..63, DB CHECK).
func (k ActionKey) Validate() error {
	if (contracts.StepKey{RunID: k.RunID, StepNo: k.StepNo}).Validate() != nil || k.Ordinal < 0 || k.Ordinal > 63 {
		return ErrInvalidAction
	}
	return nil
}

// CanonicalAction is the immutable logical action whose canonical encoding
// is digested and approved. Args hold only canonical-encodable values
// (string, int64, bool) produced by the capability schema parser.
type CanonicalAction struct {
	ID                contracts.UUID
	Key               ActionKey
	OwnerID           contracts.UUID
	CapabilityID      contracts.UUID
	AccountID         *contracts.UUID
	Version           int64 // manifest (tool) version
	Operation         string
	Destination       contracts.Target
	Args              map[string]any
	AttachmentDigests []contracts.Digest
	Preconditions     map[string]string
	PolicyRevision    int64
	Fence             contracts.Fence
	ExpiresAt         time.Time
	SideEffect        string
	ApprovalFloor     string
	RetryClass        string
}

// ErrInvalidAction is returned for a malformed canonical action.
var ErrInvalidAction = errors.New("actionledger: invalid canonical action")

// IdempotencyKey is the stable provider idempotency key of an action
// (actions CHECK idempotency_key = 'pa-' || id). It is derived from the
// server-generated action ID only and never contains a secret.
func IdempotencyKey(id contracts.UUID) string { return "pa-" + id.String() }

func validPrecondition(k, v string) bool {
	if k == "" || len(k) > 64 || len(v) > 256 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// Validate checks structure.
func (a CanonicalAction) Validate() error {
	if a.ID.Validate() != nil || a.Key.Validate() != nil || a.OwnerID.Validate() != nil ||
		a.CapabilityID.Validate() != nil || a.Version < 1 || a.Destination.Validate() != nil ||
		a.Destination.Operation != a.Operation || a.PolicyRevision < 1 || a.Fence.Validate() != nil ||
		a.ExpiresAt.IsZero() || a.Args == nil || len(a.AttachmentDigests) > 16 || len(a.Preconditions) > 16 {
		return ErrInvalidAction
	}
	if a.AccountID != nil && a.AccountID.Validate() != nil {
		return ErrInvalidAction
	}
	for _, d := range a.AttachmentDigests {
		if d.Validate() != nil {
			return ErrInvalidAction
		}
	}
	for k, v := range a.Preconditions {
		if !validPrecondition(k, v) {
			return ErrInvalidAction
		}
	}
	if a.SideEffect == "" || a.ApprovalFloor == "" || a.RetryClass == "" {
		return ErrInvalidAction
	}
	return nil
}

// timeLayout is the canonical UTC timestamp form (microsecond precision,
// matching timestamptz).
const timeLayout = "2006-01-02T15:04:05.000000Z"

func (a CanonicalAction) document() map[string]any {
	atts := make([]string, 0, len(a.AttachmentDigests))
	for _, d := range a.AttachmentDigests {
		atts = append(atts, d.String())
	}
	slices.Sort(atts)
	pre := map[string]string{}
	for k, v := range a.Preconditions {
		pre[k] = v
	}
	var account any
	if a.AccountID != nil {
		account = a.AccountID.String()
	}
	return map[string]any{
		"v":               int64(EncodingVersion),
		"kind":            "action",
		"action_id":       a.ID.String(),
		"owner_id":        a.OwnerID.String(),
		"run_id":          a.Key.RunID.String(),
		"step_no":         int64(a.Key.StepNo),
		"ordinal":         int64(a.Key.Ordinal),
		"capability_id":   a.CapabilityID.String(),
		"tool_version":    a.Version,
		"account_id":      account,
		"operation":       a.Operation,
		"destination":     map[string]any{"origin": a.Destination.Origin, "path": a.Destination.Path, "method": a.Destination.Method, "operation": a.Destination.Operation, "resource_id": a.Destination.ResourceID},
		"args":            a.Args,
		"attachments":     atts,
		"preconditions":   pre,
		"policy_revision": a.PolicyRevision,
		"fence":           map[string]any{"restore_epoch": a.Fence.RestoreEpoch, "halt_generation": a.Fence.HaltGeneration},
		"expires_at":      a.ExpiresAt.UTC().Format(timeLayout),
		"idempotency_key": IdempotencyKey(a.ID),
		"side_effect":     a.SideEffect,
		"approval_floor":  a.ApprovalFloor,
		"retry_class":     a.RetryClass,
	}
}

// Encode returns the canonical encoding (version 1) and its SHA-256 digest.
// The digest covers owner/run/step/ordinal/action ID, tool version, account,
// destination, args, sorted attachment digests, preconditions, policy
// revision, fence, expiry, provider key and effect class (PA-06).
func (a CanonicalAction) Encode() ([]byte, contracts.Digest, error) {
	if err := a.Validate(); err != nil {
		return nil, contracts.Digest{}, err
	}
	a.ExpiresAt = a.ExpiresAt.UTC().Truncate(time.Microsecond)
	b, err := canonical.Marshal(a.document())
	if err != nil || len(b) > MaxCanonicalBytes {
		return nil, contracts.Digest{}, ErrInvalidAction
	}
	return b, contracts.SHA256(b), nil
}

type wireDoc struct {
	V              int64             `json:"v"`
	Kind           string            `json:"kind"`
	ActionID       contracts.UUID    `json:"action_id"`
	OwnerID        contracts.UUID    `json:"owner_id"`
	RunID          contracts.UUID    `json:"run_id"`
	StepNo         int32             `json:"step_no"`
	Ordinal        int               `json:"ordinal"`
	CapabilityID   contracts.UUID    `json:"capability_id"`
	ToolVersion    int64             `json:"tool_version"`
	AccountID      *contracts.UUID   `json:"account_id"`
	Operation      string            `json:"operation"`
	Destination    contracts.Target  `json:"destination"`
	Args           json.RawMessage   `json:"args"`
	Attachments    []string          `json:"attachments"`
	Preconditions  map[string]string `json:"preconditions"`
	PolicyRevision int64             `json:"policy_revision"`
	Fence          contracts.Fence   `json:"fence"`
	ExpiresAt      string            `json:"expires_at"`
	IdempotencyKey string            `json:"idempotency_key"`
	SideEffect     string            `json:"side_effect"`
	ApprovalFloor  string            `json:"approval_floor"`
	RetryClass     string            `json:"retry_class"`
}

// Decode parses a stored canonical encoding and verifies that it
// re-encodes to exactly the same bytes (so dispatch uses precisely the
// approved bytes; a non-round-tripping row is rejected).
func Decode(b []byte) (CanonicalAction, error) {
	var w wireDoc
	if err := contracts.DecodeStrict(bytes.NewReader(b), &w); err != nil || w.V != EncodingVersion || w.Kind != "action" {
		return CanonicalAction{}, ErrInvalidAction
	}
	exp, err := time.Parse(timeLayout, w.ExpiresAt)
	if err != nil {
		return CanonicalAction{}, ErrInvalidAction
	}
	args, err := decodeArgs(w.Args)
	if err != nil {
		return CanonicalAction{}, ErrInvalidAction
	}
	a := CanonicalAction{ID: w.ActionID, Key: ActionKey{RunID: w.RunID, StepNo: w.StepNo, Ordinal: w.Ordinal},
		OwnerID: w.OwnerID, CapabilityID: w.CapabilityID, AccountID: w.AccountID, Version: w.ToolVersion,
		Operation: w.Operation, Destination: w.Destination, Args: args, Preconditions: w.Preconditions,
		PolicyRevision: w.PolicyRevision, Fence: w.Fence, ExpiresAt: exp, SideEffect: w.SideEffect,
		ApprovalFloor: w.ApprovalFloor, RetryClass: w.RetryClass}
	if len(a.Preconditions) == 0 {
		a.Preconditions = nil
	}
	for _, h := range w.Attachments {
		var d contracts.Digest
		if err := d.UnmarshalText([]byte(h)); err != nil {
			return CanonicalAction{}, ErrInvalidAction
		}
		a.AttachmentDigests = append(a.AttachmentDigests, d)
	}
	re, _, err := a.Encode()
	if err != nil || !bytes.Equal(re, b) || w.IdempotencyKey != IdempotencyKey(a.ID) {
		return CanonicalAction{}, ErrInvalidAction
	}
	return a, nil
}

func decodeArgs(raw json.RawMessage) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, ErrInvalidAction
	}
	for k, v := range m {
		switch x := v.(type) {
		case string, bool:
		case json.Number:
			n, err := strconv.ParseInt(x.String(), 10, 64)
			if err != nil {
				return nil, ErrInvalidAction
			}
			m[k] = n
		default:
			return nil, ErrInvalidAction
		}
	}
	return m, nil
}

// ArgsJSON returns the canonical encoding of the args object only (the
// request body the adapter sends).
func (a CanonicalAction) ArgsJSON() ([]byte, error) {
	b, err := canonical.Marshal(a.Args)
	if err != nil {
		return nil, ErrInvalidAction
	}
	return b, nil
}
