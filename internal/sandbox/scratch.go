package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// DirScratch provides per-lease scratch directories under Root without a
// kernel-enforced size limit. It is used by unit tests and as the base of
// TmpfsScratch; production uses TmpfsScratch (Linux) so DiskBytes is
// enforced by the host kernel. Workspace import/export enforces the file
// and expanded caps independently of the backing store.
type DirScratch struct {
	Root string
	// UID/GID own the scratch root and out/ inside the sandbox (-1 keeps
	// the creating user, e.g. in unit tests).
	UID, GID int
}

func (d DirScratch) dir(lease contracts.UUID) (string, error) {
	if lease.Validate() != nil || d.Root == "" {
		return "", errors.New("sandbox: invalid scratch lease")
	}
	return filepath.Join(d.Root, lease.String()), nil
}

// Path returns the scratch directory of lease.
func (d DirScratch) Path(lease contracts.UUID) (string, error) { return d.dir(lease) }

// Create makes the scratch root with in/ (supervisor-owned, read-only to the
// sandbox user) and out/ (sandbox-owned).
func (d DirScratch) Create(_ context.Context, lease contracts.UUID, _ int64) (string, error) {
	p, err := d.dir(lease)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d.Root, 0o700); err != nil {
		return "", err
	}
	if err := os.Mkdir(p, 0o755); err != nil {
		return "", err
	}
	return p, d.populate(p)
}

func (d DirScratch) populate(p string) error {
	if err := os.Mkdir(filepath.Join(p, importDir), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := os.Mkdir(filepath.Join(p, exportDir), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if d.UID >= 0 {
		if err := os.Chown(p, d.UID, d.GID); err != nil {
			return err
		}
		if err := os.Chown(filepath.Join(p, exportDir), d.UID, d.GID); err != nil {
			return err
		}
	}
	return nil
}

// Destroy removes the scratch directory.
func (d DirScratch) Destroy(_ context.Context, lease contracts.UUID) error {
	p, err := d.dir(lease)
	if err != nil {
		return err
	}
	return os.RemoveAll(p)
}
