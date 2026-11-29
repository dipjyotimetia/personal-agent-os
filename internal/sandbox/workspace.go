package sandbox

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// ArtifactStore is the narrow PA-17 port used by workspace import/export.
// Open must resolve ref within owner and return the authoritative stored
// Ref (digest and labels verified against the artifact row) with its
// content; it must fail for another owner's artifact. Create stores new
// owner-scoped content and returns its ref.
type ArtifactStore interface {
	Open(ctx context.Context, owner contracts.UUID, ref contracts.Ref) (contracts.Ref, io.ReadCloser, error)
	Create(ctx context.Context, owner contracts.UUID, name string, labels contracts.LabelEnvelope, r io.Reader) (contracts.Ref, error)
}

// Workspace directories inside the scratch root. Imported artifacts are
// placed at in/<artifact-id>; only files directly under out/ can be
// exported. No caller-supplied host path exists anywhere.
const (
	importDir = "in"
	exportDir = "out"
)

var exportNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Workspace errors.
var (
	ErrWorkspaceName   = errors.New("sandbox: invalid workspace name")
	ErrWorkspaceEscape = errors.New("sandbox: workspace path escape or non-regular file")
	ErrWorkspaceSize   = errors.New("sandbox: workspace size cap exceeded")
	ErrWorkspaceDigest = errors.New("sandbox: imported content digest mismatch")
)

// sandboxOutputBase is joined into every exported label: sandbox output is
// produced by untrusted code/content and is therefore untrusted and tainted
// regardless of its inputs (INV-03; derived output never gains authority).
var sandboxOutputBase = contracts.LabelEnvelope{
	Integrity:       contracts.IntegrityUntrusted,
	Confidentiality: contracts.ConfidentialityPublic,
	Residency:       contracts.ResidencyHostedAllowed,
	Tainted:         true,
}

// WorkspaceIO implements the PA-08 Workspace interface over a supervisor's
// leases and an ArtifactStore.
type WorkspaceIO struct {
	sup   *Supervisor
	store ArtifactStore
}

// NewWorkspace returns the workspace port for sup.
func NewWorkspace(sup *Supervisor, store ArtifactStore) *WorkspaceIO {
	return &WorkspaceIO{sup: sup, store: store}
}

func (w *WorkspaceIO) activeLease(id contracts.UUID) (SandboxLease, string, error) {
	w.sup.mu.Lock()
	defer w.sup.mu.Unlock()
	jl, ok := w.sup.st.Leases[id.String()]
	if !ok {
		return SandboxLease{}, "", errNotFound
	}
	if jl.Lease.State != StateActive || jl.Lease.ExpiredAt(w.sup.cfg.Clock()) {
		return SandboxLease{}, "", errExpired
	}
	p, err := w.sup.deps.Scratch.Path(id)
	if err != nil {
		return SandboxLease{}, "", errRuntime
	}
	return jl.Lease, p, nil
}

// Import copies an owner-scoped artifact into in/<artifact-id> of the
// lease's scratch workspace after verifying digest and size caps. The
// authoritative ref's labels are recorded for the lease's export labels.
func (w *WorkspaceIO) Import(ctx context.Context, lease contracts.UUID, ref contracts.Ref) error {
	if ref.Validate() != nil {
		return errInvalid
	}
	l, scratch, err := w.activeLease(lease)
	if err != nil {
		return err
	}
	stored, rc, err := w.store.Open(ctx, l.OwnerID, ref)
	if err != nil {
		return contracts.NewError(contracts.CodeNotFound, "artifact not found")
	}
	defer func() { _ = rc.Close() }()
	if !stored.SameIdentity(ref) || stored.Validate() != nil {
		return contracts.NewError(contracts.CodeNotFound, "artifact not found")
	}
	root, err := os.OpenRoot(scratch)
	if err != nil {
		return errRuntime
	}
	defer func() { _ = root.Close() }()
	used, err := treeSize(root.FS())
	if err != nil {
		return errRuntime
	}
	if err := root.Mkdir(importDir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return errRuntime
	}
	if fi, err := root.Lstat(importDir); err != nil || !fi.IsDir() {
		return ErrWorkspaceEscape
	}
	name := importDir + "/" + stored.ID.String()
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return ErrWorkspaceEscape
	}
	budget := min(int64(MaxFileBytes), l.Quota.DiskBytes-used, int64(MaxDiskBytes)-used)
	h := sha256.New()
	n, cerr := io.Copy(io.MultiWriter(f, h), io.LimitReader(rc, budget+1))
	closeErr := f.Close()
	if cerr != nil || closeErr != nil || n > budget {
		_ = root.Remove(name)
		if n > budget {
			return ErrWorkspaceSize
		}
		return errRuntime
	}
	if contracts.Digest(h.Sum(nil)) != stored.Digest {
		_ = root.Remove(name)
		return ErrWorkspaceDigest
	}
	w.sup.mu.Lock()
	defer w.sup.mu.Unlock()
	jl := w.sup.st.Leases[lease.String()]
	jl.Inputs = append(jl.Inputs, stored)
	w.sup.st.Leases[lease.String()] = jl
	_ = w.sup.deps.Journal.Save(w.sup.st)
	return nil
}

// Export stores out/<name> as a new owner-scoped artifact. The file must
// be a regular file (no symlink, device, directory) within the size cap;
// its label is the join of every imported input with the untrusted,
// tainted sandbox-output base label.
func (w *WorkspaceIO) Export(ctx context.Context, lease contracts.UUID, name string) (contracts.Ref, error) {
	if !exportNameRe.MatchString(name) {
		return contracts.Ref{}, ErrWorkspaceName
	}
	l, scratch, err := w.activeLease(lease)
	if err != nil {
		return contracts.Ref{}, err
	}
	root, err := os.OpenRoot(scratch)
	if err != nil {
		return contracts.Ref{}, errRuntime
	}
	defer func() { _ = root.Close() }()
	if fi, err := root.Lstat(exportDir); err != nil || !fi.IsDir() {
		return contracts.Ref{}, ErrWorkspaceEscape
	}
	rel := exportDir + "/" + name
	fi, err := root.Lstat(rel)
	if err != nil || !fi.Mode().IsRegular() {
		return contracts.Ref{}, ErrWorkspaceEscape
	}
	if fi.Size() > MaxFileBytes {
		return contracts.Ref{}, ErrWorkspaceSize
	}
	f, err := root.Open(rel)
	if err != nil {
		return contracts.Ref{}, ErrWorkspaceEscape
	}
	defer func() { _ = f.Close() }()
	// Re-check the opened file (the sandbox may race a swap after Lstat):
	// it must still be the same regular file.
	ofi, err := f.Stat()
	if err != nil || !ofi.Mode().IsRegular() || !os.SameFile(fi, ofi) {
		return contracts.Ref{}, ErrWorkspaceEscape
	}
	w.sup.mu.Lock()
	inputs := w.sup.st.Leases[lease.String()].Inputs
	w.sup.mu.Unlock()
	labels := []contracts.LabelEnvelope{sandboxOutputBase}
	for _, in := range inputs {
		labels = append(labels, in.Labels)
	}
	lab, err := contracts.Join(labels...)
	if err != nil {
		return contracts.Ref{}, contracts.NewError(contracts.CodeForbidden, "labels unavailable")
	}
	lr := &capReader{r: f, left: MaxFileBytes}
	ref, err := w.store.Create(ctx, l.OwnerID, name, lab, lr)
	if lr.over {
		return contracts.Ref{}, ErrWorkspaceSize
	}
	if err != nil {
		return contracts.Ref{}, contracts.NewError(contracts.CodeUnavailable, "artifact store unavailable")
	}
	return ref, nil
}

// capReader fails once more than left bytes are read (the file may grow
// after the size check).
type capReader struct {
	r    io.Reader
	left int64
	over bool
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left < 0 {
		c.over = true
		return 0, ErrWorkspaceSize
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		c.over = true
		return 0, ErrWorkspaceSize
	}
	return n, err
}

// treeSize sums regular file sizes under fsys without following symlinks.
func treeSize(fsys fs.FS) (int64, error) {
	var total int64
	err := fs.WalkDir(fsys, ".", func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			fi, err := d.Info()
			if err != nil {
				return err
			}
			total += fi.Size()
		}
		return nil
	})
	return total, err
}
