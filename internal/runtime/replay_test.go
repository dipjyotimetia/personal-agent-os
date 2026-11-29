package runtime_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"

	"github.com/dipjyotimetia/personal-agent-os/internal/runtime"
	"github.com/dipjyotimetia/personal-agent-os/internal/runtime/runtimetest"
)

// fixtureContinueAsNewEvents must equal the threshold used when the
// committed histories were recorded (test/integration
// recordContinueAsNewEvents); the threshold is part of the command sequence.
const fixtureContinueAsNewEvents = 40

const fixtureDir = "../../test/fixtures/temporal"

func loadFixtures(t *testing.T) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(fixtureDir, "agentrun-v1-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no recorded AgentRun history fixtures found (mandatory; record with PA_RECORD_TEMPORAL_FIXTURES=1)")
	}
	out := map[string][]byte{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(p)] = b
	}
	return out
}

func replayer(t *testing.T, cfg runtime.WorkflowConfig) worker.WorkflowReplayer {
	t.Helper()
	r := worker.NewWorkflowReplayer()
	runtime.RegisterWorkflow(r, &runtime.Workflows{Config: cfg})
	return r
}

// TestPA02_A05_ReplayRecordedHistories replays every committed synthetic
// history (recorded from the real Temporal 1.32.2 server: Continue-As-New
// chain with an approval after the restart, approval denied, single step)
// against the current workflow code. A failure means a code change broke
// compatibility with running workflows and needs versioning, not a fixture
// refresh.
func TestPA02_A05_ReplayRecordedHistories(t *testing.T) {
	r := replayer(t, runtime.WorkflowConfig{ContinueAsNewEvents: fixtureContinueAsNewEvents})
	for name, b := range loadFixtures(t) {
		h, err := client.HistoryFromJSON(strings.NewReader(string(b)), client.HistoryJSONOptions{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := r.ReplayWorkflowHistory(quietLogger(), h); err != nil {
			t.Errorf("%s: replay failed: %v", name, err)
		}
		if found := runtimetest.ScanForCanaries(runtimetest.HistoryContent(h)); len(found) > 0 {
			t.Errorf("%s: fixture contains content markers %v", name, found)
		}
	}
}

// TestPA02_A05_ReplayNegativeControlThreshold: replaying a history that
// continued-as-new with a different threshold must fail (the replayer
// detects a changed command sequence rather than accepting it).
func TestPA02_A05_ReplayNegativeControlThreshold(t *testing.T) {
	fx := loadFixtures(t)
	b, ok := fx["agentrun-v1-can-approval-a.json"]
	if !ok {
		t.Fatal("missing Continue-As-New fixture")
	}
	h, err := client.HistoryFromJSON(strings.NewReader(string(b)), client.HistoryJSONOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r := replayer(t, runtime.WorkflowConfig{ContinueAsNewEvents: 10000})
	if err := r.ReplayWorkflowHistory(quietLogger(), h); err == nil {
		t.Fatal("negative control: replay with changed Continue-As-New threshold succeeded")
	}
}

// forbiddenInWorkflow lists calls that are nondeterministic or perform I/O
// and must never appear in workflow code (PA-02: "Deterministic workflow
// clock, timers, selectors; no I/O/random").
var forbiddenInWorkflow = map[string]bool{
	"time.Now": true, "time.Sleep": true, "time.After": true, "time.NewTimer": true, "time.Tick": true,
	"time.NewTicker": true, "time.Since": true, "time.Until": true,
	"rand.Int": true, "rand.Intn": true, "rand.Read": true, "rand.Float64": true,
	"os.Getenv": true, "os.ReadFile": true, "contracts.NewV4": true, "contracts.NewV7": true,
}

func determinismViolations(t *testing.T, src string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "workflow.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var v []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.GoStmt:
			v = append(v, "go statement")
		case *ast.SelectStmt:
			v = append(v, "native select")
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && forbiddenInWorkflow[id.Name+"."+x.Sel.Name] {
				v = append(v, id.Name+"."+x.Sel.Name)
			}
		case *ast.ImportSpec:
			for _, bad := range []string{`"net`, `"os"`, `"math/rand`, `"crypto/rand"`, `"github.com/jackc/pgx`} {
				if strings.HasPrefix(x.Path.Value, bad) {
					v = append(v, "import "+x.Path.Value)
				}
			}
		}
		return true
	})
	return v
}

// TestPA02_A05_WorkflowSourceDeterminism statically guards workflow.go
// against wall-clock time, randomness, ID generation, goroutines, native
// select and I/O imports; with a planted-violation negative control.
func TestPA02_A05_WorkflowSourceDeterminism(t *testing.T) {
	src, err := os.ReadFile("workflow.go")
	if err != nil {
		t.Fatal(err)
	}
	if v := determinismViolations(t, string(src)); len(v) > 0 {
		t.Fatalf("workflow.go nondeterminism: %v", v)
	}
	planted := `package runtime
import ("time"; "math/rand"; "net/http")
func f() { _ = time.Now(); _ = rand.Intn(3); go f(); select {}; _ = http.Get }`
	v := determinismViolations(t, planted)
	for _, want := range []string{"time.Now", "rand.Intn", "go statement", "native select", `import "math/rand"`, `import "net/http"`} {
		found := false
		for _, x := range v {
			found = found || x == want
		}
		if !found {
			t.Errorf("negative control: %q not detected in %v", want, v)
		}
	}
}
