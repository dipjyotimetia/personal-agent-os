package sandbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// memArtifacts is an owner-scoped in-memory ArtifactStore.
type memArtifacts struct {
	mu      sync.Mutex
	content map[contracts.UUID][]byte
	refs    map[contracts.UUID]contracts.Ref
	owner   map[contracts.UUID]contracts.UUID
	created []contracts.Ref
}

func newMemArtifacts() *memArtifacts {
	return &memArtifacts{content: map[contracts.UUID][]byte{}, refs: map[contracts.UUID]contracts.Ref{},
		owner: map[contracts.UUID]contracts.UUID{}}
}

func (m *memArtifacts) put(owner contracts.UUID, data []byte, l contracts.LabelEnvelope) contracts.Ref {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := contracts.Ref{ID: contracts.NewV7(), Digest: contracts.SHA256(data), Labels: l}
	m.content[r.ID], m.refs[r.ID], m.owner[r.ID] = data, r, owner
	return r
}

func (m *memArtifacts) Open(_ context.Context, owner contracts.UUID, ref contracts.Ref) (contracts.Ref, io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.refs[ref.ID]
	if !ok || m.owner[ref.ID] != owner {
		return contracts.Ref{}, nil, errors.New("not found")
	}
	return r, io.NopCloser(bytes.NewReader(m.content[ref.ID])), nil
}

func (m *memArtifacts) Create(_ context.Context, owner contracts.UUID, _ string, l contracts.LabelEnvelope, r io.Reader) (contracts.Ref, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return contracts.Ref{}, err
	}
	ref := m.put(owner, b, l)
	m.mu.Lock()
	m.created = append(m.created, ref)
	m.mu.Unlock()
	return ref, nil
}

func personal(src ...contracts.UUID) contracts.LabelEnvelope {
	return contracts.LabelEnvelope{Integrity: contracts.IntegrityOwnerConfirmed, Confidentiality: contracts.ConfidentialityPersonal,
		Residency: contracts.ResidencyLocalOnly, SourceIDs: src}
}

func wsSetup(t *testing.T) (*harness, *WorkspaceIO, *memArtifacts, SandboxLease, string) {
	t.Helper()
	h := newHarness(t)
	arts := newMemArtifacts()
	ws := NewWorkspace(h.sup, arts)
	l := h.acquire(ProfileOfflineCode)
	dir, err := DirScratch{Root: h.scratch}.Path(l.ID)
	if err != nil {
		t.Fatal(err)
	}
	return h, ws, arts, l, dir
}

func TestPA08_A06_ImportVerifiesOwnerDigestAndSize(t *testing.T) {
	_, ws, arts, l, dir := wsSetup(t)
	ctx := context.Background()
	src := contracts.NewV7()
	ref := arts.put(l.OwnerID, []byte("synthetic input"), personal(src))
	if err := ws.Import(ctx, l.ID, ref); err != nil {
		t.Fatalf("import: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, importDir, ref.ID.String()))
	if err != nil || string(b) != "synthetic input" {
		t.Fatalf("imported content: %v %q", err, b)
	}
	// Another owner's artifact is not importable (no cross-owner existence leak).
	other := arts.put(contracts.NewV7(), []byte("other owner"), personal())
	if err := ws.Import(ctx, l.ID, other); contracts.CodeOf(err) != contracts.CodeNotFound {
		t.Fatalf("cross-owner import = %v", err)
	}
	// Presented ref hints must match the authoritative row.
	forged := ref
	forged.Labels.Confidentiality = contracts.ConfidentialityPublic
	if err := ws.Import(ctx, l.ID, forged); contracts.CodeOf(err) != contracts.CodeNotFound {
		t.Fatalf("label-forged import = %v", err)
	}
	// Content that does not match its stored digest is rejected and removed.
	bad := arts.put(l.OwnerID, []byte("original"), personal())
	arts.mu.Lock()
	arts.content[bad.ID] = []byte("tampered")
	arts.mu.Unlock()
	if err := ws.Import(ctx, l.ID, bad); !errors.Is(err, ErrWorkspaceDigest) {
		t.Fatalf("tampered import = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, importDir, bad.ID.String())); !os.IsNotExist(err) {
		t.Fatal("tampered import left on disk")
	}
}

func TestPA08_A06_ImportSizeCap(t *testing.T) {
	h := newHarness(t)
	arts := newMemArtifacts()
	ws := NewWorkspace(h.sup, arts)
	r := h.req(ProfileOfflineCode)
	r.Quota.DiskBytes = 1 << 20
	l, err := h.sup.Acquire(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	big := arts.put(l.OwnerID, bytes.Repeat([]byte("x"), (1<<20)+1), personal())
	if err := ws.Import(context.Background(), l.ID, big); !errors.Is(err, ErrWorkspaceSize) {
		t.Fatalf("oversize import = %v", err)
	}
}

func TestPA08_A06_ExportRejectsEscapes(t *testing.T) {
	_, ws, _, l, dir := wsSetup(t)
	ctx := context.Background()
	out := filepath.Join(dir, exportDir)
	secret := filepath.Join(t.TempDir(), "host-secret")
	if err := os.WriteFile(secret, []byte("synthetic host file"), 0o600); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink(secret, filepath.Join(out, "abs-link")))
	must(os.Symlink("../../../../etc/hosts", filepath.Join(out, "rel-link")))
	must(os.Mkdir(filepath.Join(out, "subdir"), 0o755))
	must(os.WriteFile(filepath.Join(dir, "outside-out"), []byte("x"), 0o644))
	for _, name := range []string{"abs-link", "rel-link", "subdir", "missing"} {
		if _, err := ws.Export(ctx, l.ID, name); !errors.Is(err, ErrWorkspaceEscape) {
			t.Errorf("export %q = %v, want ErrWorkspaceEscape", name, err)
		}
	}
	for _, name := range []string{"../outside-out", "..", ".", "/etc/passwd", "a/b", "", ".hidden", "x\x00y",
		strings.Repeat("a", 200), "..\\x"} {
		if _, err := ws.Export(ctx, l.ID, name); !errors.Is(err, ErrWorkspaceName) {
			t.Errorf("export %q = %v, want ErrWorkspaceName", name, err)
		}
	}
	// out/ itself replaced by a symlink to a host directory.
	must(os.RemoveAll(out))
	must(os.Symlink(filepath.Dir(secret), out))
	if _, err := ws.Export(ctx, l.ID, "host-secret"); !errors.Is(err, ErrWorkspaceEscape) {
		t.Errorf("export through symlinked out/ = %v", err)
	}
}

func TestPA08_A06_ExportLabelsAndCap(t *testing.T) {
	_, ws, arts, l, dir := wsSetup(t)
	ctx := context.Background()
	src := contracts.NewV7()
	in := arts.put(l.OwnerID, []byte("private input"), personal(src))
	if err := ws.Import(ctx, l.ID, in); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, exportDir, "result.txt"), []byte("derived result"), 0o644); err != nil {
		t.Fatal(err)
	}
	ref, err := ws.Export(ctx, l.ID, "result.txt")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	lab := ref.Labels
	if lab.Integrity != contracts.IntegrityUntrusted || !lab.Tainted || lab.Confidentiality != contracts.ConfidentialityPersonal ||
		lab.Residency != contracts.ResidencyLocalOnly || len(lab.SourceIDs) != 1 || lab.SourceIDs[0] != src {
		t.Fatalf("export labels = %+v", lab)
	}
	if ref.Digest != contracts.SHA256([]byte("derived result")) {
		t.Fatal("export digest mismatch")
	}
	f, err := os.Create(filepath.Join(dir, exportDir, "huge.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := ws.Export(ctx, l.ID, "huge.bin"); !errors.Is(err, ErrWorkspaceSize) {
		t.Fatalf("oversize export = %v", err)
	}
}

func TestPA08_A06_NoWorkspaceAfterLeaseEnds(t *testing.T) {
	h, ws, arts, l, dir := wsSetup(t)
	ctx := context.Background()
	if err := h.sup.Stop(ctx, l.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("scratch not destroyed on stop (workspace must not be shared/reused)")
	}
	ref := arts.put(l.OwnerID, []byte("x"), personal())
	if err := ws.Import(ctx, l.ID, ref); contracts.CodeOf(err) != contracts.CodeExpired {
		t.Fatalf("import into stopped lease = %v", err)
	}
	// Two live leases never share a scratch directory.
	a, b := h.acquire(ProfileOfflineCode), h.acquire(ProfileOfflineCode)
	pa, _ := DirScratch{Root: h.scratch}.Path(a.ID)
	pb, _ := DirScratch{Root: h.scratch}.Path(b.ID)
	if pa == pb {
		t.Fatal("leases share scratch")
	}
}
