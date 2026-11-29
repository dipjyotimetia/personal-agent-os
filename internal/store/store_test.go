package store

import (
	"context"
	"errors"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/dipjyotimetia/personal-agent-os/migrations"
)

// TestW0_01c_MigrationInventory checks the embedded migration inventory
// statically: stage order M01 -> M02 -> M03 -> (00004 unused, reserved for
// PA-02 m03b) -> M04 00005-00007 (W0-03) -> M05 sandbox 00008 (W0-04),
// owning PA header,
// Up and dev-only guarded Down sections.
func TestW0_01c_MigrationInventory(t *testing.T) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"00001_m01_identity_policy_system.sql",
		"00002_m02_bots_artifacts.sql",
		"00003_m03_runs_outbox_lineage.sql",
		"00005_m04_capabilities_actions.sql",
		"00006_m04_approvals.sql",
		"00007_m04_audit.sql",
		"00008_m05_sandbox.sql",
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("migration inventory = %v, want %v", names, want)
	}
	owner := regexp.MustCompile(`(?m)^--\s+PA-\d\d: `)
	for i, n := range names {
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		stage := []string{"-- M01", "-- M02", "-- M03", "-- M04", "-- M04", "-- M04", "-- M05"}[i]
		if !strings.HasPrefix(s, stage) {
			t.Errorf("%s: header must start with %q", n, stage)
		}
		if !owner.MatchString(s) {
			t.Errorf("%s: header must name owning PA and tables", n)
		}
		up, down := strings.Index(s, "-- +goose Up"), strings.Index(s, "-- +goose Down")
		if up < 0 || down < up {
			t.Errorf("%s: missing ordered goose Up/Down sections", n)
			continue
		}
		d := s[down:]
		if !strings.Contains(d, "DEV ONLY") || !strings.Contains(d, "refusing") {
			t.Errorf("%s: Down section must be documented DEV ONLY and guarded against data", n)
		}
		if strings.Contains(strings.ToLower(s[up:down]), "gen_random_uuid") {
			t.Errorf("%s: IDs are application generated; no DB-side UUID default", n)
		}
	}
	if !strings.Contains(migrations.BootstrapRolesSQL, "CREATE ROLE") {
		t.Fatal("bootstrap roles script not embedded")
	}
}

func TestW0_01c_EmptyDSNRejected(t *testing.T) {
	ctx := context.Background()
	if err := Migrate(ctx, ""); !errors.Is(err, ErrNoDSN) {
		t.Fatalf("Migrate(\"\") = %v, want ErrNoDSN", err)
	}
	if err := Bootstrap(ctx, ""); !errors.Is(err, ErrNoDSN) {
		t.Fatalf("Bootstrap(\"\") = %v, want ErrNoDSN", err)
	}
}
