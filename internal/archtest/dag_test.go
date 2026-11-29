// Package archtest enforces the W0-01b / AUD-01-T1 import DAG:
//   - internal/contracts imports only the standard library;
//   - internal/policy imports only the standard library and internal/contracts;
//   - no production (non-test) package depends on a test-fake package
//     (any module package whose last path element ends in "test", e.g.
//     policytest; a production package so named is flagged, failing closed);
//   - every third-party package belongs to an approved, ADR-011-pinned
//     module (W0-01c: pgx, goose and their transitive modules), and only
//     approved importer packages (internal/store) import third-party code
//     directly; internal/contracts, internal/policy and migrations stay
//     standard-library only (transitively);
//   - internal/sandbox/egress (W0-04 egress proxy) imports only the
//     standard library: the proxy policy has no DB, store or sandbox state;
//   - the package graph loads without errors (import cycles are reported by
//     `go list` as package errors).
//
// The test shells out to `go list -e -deps -json ./...` with GOPROXY=off,
// GOFLAGS=-mod=readonly and GOWORK=off, so it never touches the network or
// rewrites go.mod. `go list` without -test excludes test-only imports, so
// _test.go files may import fakes while production code may not.
package archtest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const modulePath = "github.com/dipjyotimetia/personal-agent-os"

type pkg struct {
	ImportPath string
	Standard   bool
	Module     *struct{ Path string }
	Deps       []string
	Imports    []string
	Error      *struct{ Err string }
	DepsErrors []*struct{ Err string }
}

// approvedModules are the third-party modules allowed in the build graph
// (ADR-011 pins github.com/jackc/pgx/v5 v5.13.0 and
// github.com/pressly/goose/v3 v3.30.2; the rest are their transitive
// modules as resolved by go mod tidy). Adding a module requires an ADR-011
// and license inventory update.
var approvedModules = map[string]bool{
	"github.com/jackc/pgx/v5":         true,
	"github.com/jackc/pgpassfile":     true,
	"github.com/jackc/pgservicefile":  true,
	"github.com/jackc/puddle/v2":      true,
	"github.com/pressly/goose/v3":     true,
	"github.com/mfridman/interpolate": true,
	"go.uber.org/multierr":            true,
	"golang.org/x/sync":               true,
	"golang.org/x/text":               true,

	// W0-02: go.temporal.io/sdk v1.52.0 (ADR-011, verified against server
	// 1.32.2 by test/integration) and its transitive modules as resolved by
	// go mod tidy. testify/objx/golang-mock are linked because the SDK's
	// internal package carries its test-suite support; no production code
	// in this module imports them.
	"go.temporal.io/sdk":                              true,
	"go.temporal.io/api":                              true,
	"github.com/facebookgo/clock":                     true,
	"github.com/gogo/protobuf":                        true,
	"github.com/golang/mock":                          true,
	"github.com/google/uuid":                          true,
	"github.com/grpc-ecosystem/go-grpc-middleware/v2": true,
	"github.com/grpc-ecosystem/grpc-gateway/v2":       true,
	"github.com/nexus-rpc/nexus-proto-annotations":    true,
	"github.com/nexus-rpc/sdk-go":                     true,
	"github.com/robfig/cron":                          true,
	"github.com/stretchr/objx":                        true,
	"github.com/stretchr/testify":                     true,
	"go.yaml.in/yaml/v3":                              true,
	"golang.org/x/net":                                true,
	"golang.org/x/sys":                                true,
	"golang.org/x/time":                               true,
	"google.golang.org/genproto/googleapis/api":       true,
	"google.golang.org/genproto/googleapis/rpc":       true,
	"google.golang.org/grpc":                          true,
	"google.golang.org/protobuf":                      true,
}

// thirdPartyImporters are module packages (path relative to the module)
// permitted to import third-party packages directly. W0-02 adds the PA-02
// runtime (pgx + Temporal SDK) and its test-fake package (Temporal API
// history types for the content scanner).
var thirdPartyImporters = map[string]bool{
	"/internal/store":               true,
	"/internal/runtime":             true,
	"/internal/runtime/runtimetest": true,
}

// rules returns violations for pkgs (the result of go list -deps -json).
func rules(pkgs []pkg) []string {
	byPath := make(map[string]pkg, len(pkgs))
	for _, p := range pkgs {
		byPath[p.ImportPath] = p
	}
	isStd := func(path string) bool {
		p, ok := byPath[path]
		return ok && p.Standard
	}
	inModule := func(path string) bool {
		return path == modulePath || strings.HasPrefix(path, modulePath+"/")
	}
	isFake := func(path string) bool {
		return inModule(path) && strings.HasSuffix(path[strings.LastIndex(path, "/")+1:], "test")
	}
	contracts := modulePath + "/internal/contracts"
	policy := modulePath + "/internal/policy"
	migrationsPkg := modulePath + "/migrations"
	egressPkg := modulePath + "/internal/sandbox/egress"
	canonicalPkg := modulePath + "/internal/canonical"

	var v []string
	for _, p := range pkgs {
		if p.Error != nil {
			v = append(v, p.ImportPath+": load error: "+p.Error.Err)
		}
		for _, e := range p.DepsErrors {
			v = append(v, p.ImportPath+": dependency error: "+e.Err)
		}
		if p.Standard {
			continue
		}
		if !inModule(p.ImportPath) {
			if p.Module == nil || !approvedModules[p.Module.Path] {
				v = append(v, "third-party package not allowed in this slice: "+p.ImportPath)
			}
			continue
		}
		if !thirdPartyImporters[strings.TrimPrefix(p.ImportPath, modulePath)] {
			for _, d := range p.Imports {
				if !isStd(d) && !inModule(d) {
					v = append(v, p.ImportPath+": direct third-party import "+d+" (only internal/store may)")
				}
			}
		}
		switch p.ImportPath {
		case migrationsPkg:
			for _, d := range p.Deps {
				if !isStd(d) {
					v = append(v, "migrations must import only stdlib, depends on "+d)
				}
			}
		case contracts:
			for _, d := range p.Deps {
				if !isStd(d) {
					v = append(v, "internal/contracts must import only stdlib, depends on "+d)
				}
			}
		case egressPkg:
			for _, d := range p.Deps {
				if !isStd(d) {
					v = append(v, "internal/sandbox/egress must import only stdlib, depends on "+d)
				}
			}
		case canonicalPkg:
			for _, d := range p.Deps {
				if !isStd(d) {
					v = append(v, "internal/canonical must import only stdlib, depends on "+d)
				}
			}
		case policy:
			for _, d := range p.Deps {
				if !isStd(d) && d != contracts {
					v = append(v, "internal/policy must import only stdlib+contracts, depends on "+d)
				}
			}
		}
		if !isFake(p.ImportPath) {
			for _, d := range p.Deps {
				if isFake(d) {
					v = append(v, "production package "+p.ImportPath+" depends on test fake "+d)
				}
			}
		}
	}
	slices.Sort(v)
	return v
}

func goList(t *testing.T) []pkg {
	t.Helper()
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	root := filepath.Dir(strings.TrimSpace(string(gomod)))
	cmd := exec.Command("go", "list", "-e", "-deps", "-json=ImportPath,Standard,Module,Deps,Imports,Error,DepsErrors", "./...")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=readonly", "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list failed: %v\n%s", err, stderr.String())
	}
	var pkgs []pkg
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p pkg
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode go list output: %v", err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

// TestAUD01_T1_ImportDAG checks the real module graph.
func TestAUD01_T1_ImportDAG(t *testing.T) {
	pkgs := goList(t)
	found := map[string]bool{}
	for _, p := range pkgs {
		found[p.ImportPath] = true
	}
	for _, want := range []string{"/internal/contracts", "/internal/policy", "/internal/policy/policytest", "/internal/store", "/migrations",
		"/internal/runtime", "/internal/runtime/runtimetest", "/internal/systemstate",
		"/internal/sandbox", "/internal/sandbox/egress", "/cmd/pa-supervisor",
		// W0-03: no new third-party importer; DB access only via internal/store.
		"/internal/canonical", "/internal/outbox", "/internal/audit", "/internal/capabilities",
		"/internal/actionledger", "/internal/approvals", "/internal/approvals/approvalstest",
		"/internal/reconciliation", "/internal/broker", "/internal/broker/effecttest"} {
		if !found[modulePath+want] {
			t.Fatalf("expected package %s in go list output", modulePath+want)
		}
	}
	if v := rules(pkgs); len(v) > 0 {
		t.Fatalf("import DAG violations:\n%s", strings.Join(v, "\n"))
	}
}

// TestAUD01_T1_ImportDAGNegativeControl proves the checker detects each
// violation class on a synthetic graph.
func TestAUD01_T1_ImportDAGNegativeControl(t *testing.T) {
	m := func(s string) string { return modulePath + s }
	pkgs := []pkg{
		{ImportPath: "fmt", Standard: true},
		{ImportPath: "example.com/thirdparty"},
		{ImportPath: m("/internal/contracts"), Deps: []string{"fmt", "example.com/thirdparty"}},
		{ImportPath: m("/internal/policy"), Deps: []string{"fmt", m("/internal/contracts"), m("/internal/other")}},
		{ImportPath: m("/internal/other"), Deps: []string{"fmt"}},
		{ImportPath: "github.com/jackc/pgx/v5", Module: &struct{ Path string }{"github.com/jackc/pgx/v5"}},
		{ImportPath: m("/internal/sneaky"), Imports: []string{"github.com/jackc/pgx/v5"}, Deps: []string{"github.com/jackc/pgx/v5"}},
		{ImportPath: m("/internal/store"), Imports: []string{"github.com/jackc/pgx/v5"}, Deps: []string{"github.com/jackc/pgx/v5"}},
		{ImportPath: m("/migrations"), Deps: []string{"github.com/jackc/pgx/v5"}},
		{ImportPath: m("/internal/policy/policytest"), Deps: []string{m("/internal/policy")}},
		{ImportPath: m("/cmd/app"), Deps: []string{m("/internal/policy/policytest")}},
		{ImportPath: m("/internal/cyclic"), Error: &struct{ Err string }{"import cycle not allowed"}},
		{ImportPath: m("/internal/sandbox/egress"), Deps: []string{"fmt", m("/internal/store")}},
		{ImportPath: m("/internal/canonical"), Deps: []string{"fmt", m("/internal/contracts")}},
		{ImportPath: m("/internal/broker"), Deps: []string{m("/internal/broker/effecttest")}},
		{ImportPath: m("/internal/broker/effecttest"), Deps: []string{m("/internal/broker")}},
	}
	v := strings.Join(rules(pkgs), "\n")
	for _, want := range []string{
		"third-party package not allowed in this slice: example.com/thirdparty",
		"internal/contracts must import only stdlib, depends on example.com/thirdparty",
		"internal/policy must import only stdlib+contracts, depends on " + m("/internal/other"),
		"production package " + m("/cmd/app") + " depends on test fake " + m("/internal/policy/policytest"),
		"import cycle not allowed",
		m("/internal/sneaky") + ": direct third-party import github.com/jackc/pgx/v5 (only internal/store may)",
		"migrations must import only stdlib, depends on github.com/jackc/pgx/v5",
		"internal/sandbox/egress must import only stdlib, depends on " + m("/internal/store"),
		"internal/canonical must import only stdlib, depends on " + m("/internal/contracts"),
		"production package " + m("/internal/broker") + " depends on test fake " + m("/internal/broker/effecttest"),
	} {
		if !strings.Contains(v, want) {
			t.Errorf("negative control: expected violation %q, got:\n%s", want, v)
		}
	}
	// Approved modules and the approved importer are not flagged.
	for _, bad := range []string{
		"third-party package not allowed in this slice: github.com/jackc/pgx/v5",
		m("/internal/store") + ": direct third-party import",
	} {
		if strings.Contains(v, bad) {
			t.Errorf("negative control: unexpected violation %q in:\n%s", bad, v)
		}
	}
	// The fake package itself may depend on production packages.
	if strings.Contains(v, "production package "+m("/internal/policy/policytest")) {
		t.Errorf("fake package wrongly flagged as production:\n%s", v)
	}
}
