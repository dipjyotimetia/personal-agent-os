// Package archtest enforces the W0-01b / AUD-01-T1 import DAG:
//   - internal/contracts imports only the standard library;
//   - internal/policy imports only the standard library and internal/contracts;
//   - no production (non-test) package depends on a test-fake package
//     (any module package whose last path element ends in "test", e.g.
//     policytest; a production package so named is flagged, failing closed);
//   - every dependency is standard library or inside this module (no
//     third-party modules in this slice);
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
			v = append(v, "third-party package not allowed in this slice: "+p.ImportPath)
			continue
		}
		for _, d := range p.Deps {
			if !isStd(d) && !inModule(d) {
				v = append(v, p.ImportPath+": third-party dependency "+d)
			}
		}
		switch p.ImportPath {
		case contracts:
			for _, d := range p.Deps {
				if !isStd(d) {
					v = append(v, "internal/contracts must import only stdlib, depends on "+d)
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
	for _, want := range []string{"/internal/contracts", "/internal/policy", "/internal/policy/policytest"} {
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
		{ImportPath: m("/internal/policy/policytest"), Deps: []string{m("/internal/policy")}},
		{ImportPath: m("/cmd/app"), Deps: []string{m("/internal/policy/policytest")}},
		{ImportPath: m("/internal/cyclic"), Error: &struct{ Err string }{"import cycle not allowed"}},
	}
	v := strings.Join(rules(pkgs), "\n")
	for _, want := range []string{
		"third-party package not allowed in this slice: example.com/thirdparty",
		"internal/contracts must import only stdlib, depends on example.com/thirdparty",
		"internal/policy must import only stdlib+contracts, depends on " + m("/internal/other"),
		"production package " + m("/cmd/app") + " depends on test fake " + m("/internal/policy/policytest"),
		"import cycle not allowed",
	} {
		if !strings.Contains(v, want) {
			t.Errorf("negative control: expected violation %q, got:\n%s", want, v)
		}
	}
	// The fake package itself may depend on production packages.
	if strings.Contains(v, "production package "+m("/internal/policy/policytest")) {
		t.Errorf("fake package wrongly flagged as production:\n%s", v)
	}
}
