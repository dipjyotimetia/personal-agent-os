package sandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// journalVersion is the on-disk journal schema version.
const journalVersion = 1

// JournalState is the supervisor's local durable witness (PA-08 Schema:
// "local supervisor durable fsync+rename journal persists maximum fence and
// lease state independent of DB"). It is the authority for the local hard
// TTL; the DB copy is a mirror that may lag during an outage.
type JournalState struct {
	Version int `json:"version"`
	// MaxFence is the componentwise maximum fence ever observed or halted
	// at. A DB fence below it (restore rollback or tampering) denies new
	// leases while the disagreement persists.
	MaxFence contracts.Fence `json:"max_fence"`
	// Blocked, when non-empty, blocks new leases until an operator clears
	// it (e.g. a sandbox that could not be confirmed stopped).
	Blocked string                  `json:"blocked,omitempty"`
	Leases  map[string]JournalLease `json:"leases"`
}

// JournalLease is one lease in the journal.
type JournalLease struct {
	Lease        SandboxLease `json:"lease"`
	DBGeneration int64        `json:"db_generation"` // last generation mirrored to the DB (0 = never)
	DBState      LeaseState   `json:"db_state,omitempty"`
	Reason       string       `json:"reason,omitempty"`
	// Inputs are the authoritative refs imported into the workspace; their
	// labels are joined into every export.
	Inputs []contracts.Ref `json:"inputs,omitempty"`
	// Evidence holds the resource counters recorded at teardown (why the
	// sandbox ended: pids.events max, memory.events oom_kill, peaks).
	Evidence map[string]string `json:"evidence,omitempty"`
}

// ErrJournalMissing is returned by Load when no journal exists and
// initialization was not requested (fail closed: a lost witness is not a
// fresh install).
var ErrJournalMissing = errors.New("sandbox: journal missing")

// ErrJournalCorrupt is returned for an unreadable or inconsistent journal.
var ErrJournalCorrupt = errors.New("sandbox: journal corrupt")

// Journal persists JournalState with write-temp, fsync, rename, fsync-dir.
type Journal struct {
	path string
}

// NewJournal returns a journal at path (its directory must exist and be
// owned by the supervisor; mode 0700 recommended).
func NewJournal(path string) *Journal { return &Journal{path: path} }

// Load reads the journal. A missing file is ErrJournalMissing unless init
// is true, in which case an empty state is returned (first install only).
func (j *Journal) Load(init bool) (JournalState, error) {
	b, err := os.ReadFile(j.path)
	if errors.Is(err, fs.ErrNotExist) {
		if !init {
			return JournalState{}, ErrJournalMissing
		}
		return JournalState{Version: journalVersion, Leases: map[string]JournalLease{}}, nil
	}
	if err != nil {
		return JournalState{}, fmt.Errorf("%w: read", ErrJournalCorrupt)
	}
	var st JournalState
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil || st.Version != journalVersion || st.MaxFence.Validate() != nil {
		return JournalState{}, ErrJournalCorrupt
	}
	if st.Leases == nil {
		st.Leases = map[string]JournalLease{}
	}
	for k, l := range st.Leases {
		if l.Lease.ID.String() != k || l.Lease.ID.Validate() != nil {
			return JournalState{}, ErrJournalCorrupt
		}
	}
	return st, nil
}

// Save atomically replaces the journal with st.
func (j *Journal) Save(st JournalState) error {
	st.Version = journalVersion
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(j.path)
	tmp, err := os.CreateTemp(dir, ".journal-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, j.path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

func maxFence(a, b contracts.Fence) contracts.Fence {
	if b.RestoreEpoch > a.RestoreEpoch {
		a.RestoreEpoch = b.RestoreEpoch
	}
	if b.HaltGeneration > a.HaltGeneration {
		a.HaltGeneration = b.HaltGeneration
	}
	return a
}

// fenceBelow reports whether f is below m in any component.
func fenceBelow(f, m contracts.Fence) bool {
	return f.RestoreEpoch < m.RestoreEpoch || f.HaltGeneration < m.HaltGeneration
}
