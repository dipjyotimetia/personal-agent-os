package archtest

// PA-01-A05 guard: every invariant INV-01..INV-12 is mapped in
// planning/invariants.json to executable tests (that really exist), to
// planned acceptance IDs (that exist in the traceability manifest), or to an
// explicit blocker, with a status from a closed set. The guard proves the
// mapping is complete and honest in form; it does not prove a named test is
// sufficient for its invariant and it does not prove that the test passed
// (evidence READMEs record runs).
//
// The negative control feeds deliberately broken maps to the same checker and
// requires each defect to be reported.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

type invariantEntry struct {
	Invariant   string   `json:"invariant"`
	Statement   string   `json:"statement"`
	OwningSpecs []string `json:"owning_specs"`
	Status      string   `json:"status"`
	Tests       []string `json:"tests"`
	Related     []string `json:"related_tests"`
	Planned     []string `json:"planned"`
	PlannedWork string   `json:"planned_work"`
	Blockers    []string `json:"blockers"`
}

type invariantMap struct {
	SchemaVersion int              `json:"schema_version"`
	Note          string           `json:"note"`
	Invariants    []invariantEntry `json:"invariants"`
}

var invariantStatuses = map[string]bool{
	"covered-partial":     true,
	"not-yet-implemented": true,
	"environment-blocked": true,
}

var testRefRe = regexp.MustCompile(`^([A-Za-z0-9_./-]+_test\.go)::(Test[A-Za-z0-9_]+)$`)
var acceptanceIDRe = regexp.MustCompile(`^(?:PA-\d{2}-A\d{2}|AUD-\d{2}-T\d+)$`)

// parseInvariantMap decodes strictly: unknown fields and trailing data fail.
func parseInvariantMap(data []byte) (invariantMap, error) {
	var m invariantMap
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("decode: %w", err)
	}
	if dec.More() {
		return m, fmt.Errorf("decode: trailing data")
	}
	return m, nil
}

// testExists reports whether file (relative to root) declares `func name(`
// at the start of a line. Only files ending in _test.go inside root qualify.
func testExists(root, file, name string) bool {
	clean := filepath.Clean(filepath.FromSlash(file))
	if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return false
	}
	data, err := os.ReadFile(filepath.Join(root, clean))
	if err != nil {
		return false
	}
	re := regexp.MustCompile(`(?m)^func ` + regexp.QuoteMeta(name) + `\(`)
	return re.Match(data)
}

// checkInvariantMap returns one sorted problem per defect. known holds the
// acceptance IDs of the traceability manifest. doc is the matrix document
// text; when non-empty every mapped test must be mentioned in it.
func checkInvariantMap(root string, m invariantMap, known map[string]bool, doc string) []string {
	var p []string
	if m.SchemaVersion != 1 {
		p = append(p, fmt.Sprintf("schema_version %d, want 1", m.SchemaVersion))
	}
	want := map[string]bool{}
	for i := 1; i <= 12; i++ {
		want[fmt.Sprintf("INV-%02d", i)] = true
	}
	seen := map[string]int{}
	for _, e := range m.Invariants {
		seen[e.Invariant]++
	}
	for id := range want {
		switch n := seen[id]; {
		case n == 0:
			p = append(p, id+": missing")
		case n > 1:
			p = append(p, fmt.Sprintf("%s: present %d times", id, n))
		}
	}
	for id := range seen {
		if !want[id] {
			p = append(p, id+": unknown invariant ID")
		}
	}
	checkRefs := func(id, kind string, refs []string) {
		dup := map[string]bool{}
		for _, r := range refs {
			if dup[r] {
				p = append(p, fmt.Sprintf("%s: duplicate %s %s", id, kind, r))
			}
			dup[r] = true
			mm := testRefRe.FindStringSubmatch(r)
			if mm == nil {
				p = append(p, fmt.Sprintf("%s: malformed %s %q (want path_test.go::TestName)", id, kind, r))
				continue
			}
			if !testExists(root, mm[1], mm[2]) {
				p = append(p, fmt.Sprintf("%s: %s %s does not exist", id, kind, r))
			}
			if doc != "" && !strings.Contains(doc, r) {
				p = append(p, fmt.Sprintf("%s: %s %s missing from invariant-test-matrix.md", id, kind, r))
			}
		}
	}
	for _, e := range m.Invariants {
		id := e.Invariant
		if !invariantStatuses[e.Status] {
			p = append(p, fmt.Sprintf("%s: status %q not allowed", id, e.Status))
		}
		if strings.TrimSpace(e.Statement) == "" || len(e.OwningSpecs) == 0 || strings.TrimSpace(e.PlannedWork) == "" {
			p = append(p, id+": statement, owning_specs and planned_work are required")
		}
		checkRefs(id, "test", e.Tests)
		checkRefs(id, "related test", e.Related)
		dup := map[string]bool{}
		for _, a := range e.Planned {
			if dup[a] {
				p = append(p, fmt.Sprintf("%s: duplicate planned ID %s", id, a))
			}
			dup[a] = true
			if !acceptanceIDRe.MatchString(a) || !known[a] {
				p = append(p, fmt.Sprintf("%s: planned acceptance ID %q not in traceability.json", id, a))
			}
		}
		for _, b := range e.Blockers {
			if !strings.HasPrefix(b, "ENV: ") && !strings.HasPrefix(b, "SCOPE: ") {
				p = append(p, fmt.Sprintf("%s: blocker %q needs ENV: or SCOPE: prefix", id, b))
			}
		}
		// Status must be consistent with its evidence.
		switch e.Status {
		case "covered-partial":
			if len(e.Tests) == 0 {
				p = append(p, id+": covered-partial needs at least one mapped test")
			}
			if len(e.Planned) == 0 {
				p = append(p, id+": covered-partial must list planned acceptance IDs for the remaining gap")
			}
		case "not-yet-implemented":
			if len(e.Tests) != 0 {
				p = append(p, id+": not-yet-implemented must not claim mapped tests (use related_tests)")
			}
			if len(e.Planned) == 0 {
				p = append(p, id+": not-yet-implemented needs planned acceptance IDs")
			}
		case "environment-blocked":
			hasEnv := false
			for _, b := range e.Blockers {
				if strings.HasPrefix(b, "ENV: ") {
					hasEnv = true
				}
			}
			if !hasEnv {
				p = append(p, id+": environment-blocked needs an ENV: blocker")
			}
		}
	}
	sort.Strings(p)
	return p
}

func traceabilityIDs(t *testing.T, root string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "planning", "traceability.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tr struct {
		Criteria []struct {
			ID string `json:"id"`
		} `json:"criteria"`
	}
	if err := json.Unmarshal(data, &tr); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, c := range tr.Criteria {
		ids[c.ID] = true
	}
	if len(ids) == 0 {
		t.Fatal("traceability.json has no criteria")
	}
	return ids
}

// TestPA01_A05_InvariantMapIsComplete checks the real repository mapping.
func TestPA01_A05_InvariantMapIsComplete(t *testing.T) {
	root := moduleRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "planning", "invariants.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseInvariantMap(data)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(root, "docs", "architecture", "invariant-test-matrix.md"))
	if err != nil {
		t.Fatal(err)
	}
	if problems := checkInvariantMap(root, m, traceabilityIDs(t, root), string(doc)); len(problems) != 0 {
		t.Fatalf("invariant map problems:\n  %s", strings.Join(problems, "\n  "))
	}
}

// TestPA01_A05_InvariantMapNegativeControl plants defects and requires the
// checker to report each of them, and a malformed file to fail to parse.
func TestPA01_A05_InvariantMapNegativeControl(t *testing.T) {
	root := moduleRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "planning", "invariants.json"))
	if err != nil {
		t.Fatal(err)
	}
	known := traceabilityIDs(t, root)
	good, err := parseInvariantMap(data)
	if err != nil {
		t.Fatal(err)
	}
	if p := checkInvariantMap(root, good, known, ""); len(p) != 0 {
		t.Fatalf("baseline map must be clean before planting defects: %v", p)
	}
	clone := func() invariantMap {
		var c invariantMap
		b, _ := json.Marshal(good)
		if err := json.Unmarshal(b, &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	// First invariant that carries a mapped test, to plant test defects in.
	withTest := -1
	for i, e := range good.Invariants {
		if len(e.Tests) > 0 {
			withTest = i
			break
		}
	}
	if withTest < 0 {
		t.Fatal("no invariant with mapped tests; negative control cannot run")
	}
	cases := []struct {
		name   string
		mutate func(*invariantMap)
		want   string
	}{
		{"missing invariant", func(m *invariantMap) { m.Invariants = m.Invariants[1:] }, "INV-01: missing"},
		{"duplicate invariant", func(m *invariantMap) { m.Invariants = append(m.Invariants, m.Invariants[0]) }, "INV-01: present 2 times"},
		{"unknown invariant", func(m *invariantMap) { m.Invariants[0].Invariant = "INV-13" }, "INV-13: unknown invariant ID"},
		{"bad status", func(m *invariantMap) { m.Invariants[0].Status = "covered" }, `status "covered" not allowed`},
		{"nonexistent test", func(m *invariantMap) {
			m.Invariants[withTest].Tests = append(m.Invariants[withTest].Tests, "internal/archtest/invariants_test.go::TestDoesNotExist")
		}, "does not exist"},
		{"test in wrong file", func(m *invariantMap) {
			m.Invariants[withTest].Tests = []string{"internal/archtest/dag_test.go::TestPA01_A05_InvariantMapIsComplete"}
		}, "does not exist"},
		{"path escape", func(m *invariantMap) {
			m.Invariants[withTest].Tests = []string{"../outside_test.go::TestX"}
		}, "does not exist"},
		{"unknown planned ID", func(m *invariantMap) {
			m.Invariants[withTest].Planned = append(m.Invariants[withTest].Planned, "PA-99-A01")
		}, "not in traceability.json"},
		{"partial without tests", func(m *invariantMap) {
			m.Invariants[withTest].Tests = nil
		}, "covered-partial needs at least one mapped test"},
		{"not-yet-implemented claiming tests", func(m *invariantMap) {
			m.Invariants[withTest].Status = "not-yet-implemented"
		}, "must not claim mapped tests"},
		{"environment-blocked without blocker", func(m *invariantMap) {
			m.Invariants[withTest].Status = "environment-blocked"
			m.Invariants[withTest].Blockers = nil
		}, "needs an ENV: blocker"},
		{"unprefixed blocker", func(m *invariantMap) {
			m.Invariants[withTest].Blockers = []string{"somebody else's problem"}
		}, "needs ENV: or SCOPE: prefix"},
	}
	for _, c := range cases {
		m := clone()
		c.mutate(&m)
		problems := strings.Join(checkInvariantMap(root, m, known, ""), "\n")
		if !strings.Contains(problems, c.want) {
			t.Errorf("%s: defect not reported (want %q), got:\n%s", c.name, c.want, problems)
		}
	}
	// A test missing from the matrix document is reported.
	if p := checkInvariantMap(root, good, known, "an empty document"); len(p) == 0 {
		t.Error("document without mapped tests not reported")
	}

	// Malformed and unknown-field files fail to parse; a synthetic bad file on
	// disk is read through the same path as the real one.
	dir := t.TempDir()
	bad := filepath.Join(dir, "invariants.json")
	for name, content := range map[string]string{
		"not json":      `{"schema_version": 1, "invariants": [`,
		"unknown field": `{"schema_version": 1, "invariants": [], "extra": true}`,
		"trailing data": `{"schema_version": 1, "invariants": []} {}`,
	} {
		if err := os.WriteFile(bad, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseInvariantMap(b); err == nil {
			t.Errorf("%s: parsed without error", name)
		}
	}
	// A syntactically valid but empty map is reported as missing all twelve.
	if err := os.WriteFile(bad, []byte(`{"schema_version": 1, "invariants": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(bad)
	empty, err := parseInvariantMap(b)
	if err != nil {
		t.Fatal(err)
	}
	if p := checkInvariantMap(root, empty, known, ""); len(p) != 12 {
		t.Errorf("empty map reported %d problems, want 12: %v", len(p), p)
	}
}
