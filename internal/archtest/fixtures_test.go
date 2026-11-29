package archtest

// W0-01d synthetic-fixture guard: test/ and evidence/ must contain synthetic
// data only. The scanner rejects secret-like strings and non-example e-mail
// addresses. Findings report file:line and rule name only, never the matched
// text, so a failing run cannot itself leak the value into CI logs.
//
// The negative control (TestAUD01_T1_FixtureScanNegativeControl) plants
// canaries, built at run time so this source file never contains them, in a
// temporary directory and requires every rule to fire; a scanner that
// silently matches nothing therefore fails the suite.

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

type fixtureRule struct {
	name string
	re   *regexp.Regexp
}

var fixtureRules = []fixtureRule{
	{"private-key-block", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{"age-secret-key", regexp.MustCompile(`AGE-SECRET-KEY-[A-Z0-9]{20,}`)},
	{"sk-style-api-key", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`)},
	{"aws-access-key-id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github-token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}`)},
	{"slack-token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}`)},
	{"dsn-inline-password", regexp.MustCompile(`postgres(?:ql)?://[^\s:@/]+:[^\s@/]+@`)},
}

var emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)

var ipv4Re = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)

// allowedMailDomain reports whether domain is example.com/.org or a
// subdomain of one (RFC 2606 reserved documentation domains). IPv4 literals
// are allowed because passwordless DSNs (user@127.0.0.1) are not mailboxes;
// inline DSN passwords are caught by the dsn-inline-password rule.
func allowedMailDomain(domain string) bool {
	d := strings.ToLower(strings.TrimRight(domain, "."))
	if ipv4Re.MatchString(d) {
		return true
	}
	for _, ok := range []string{"example.com", "example.org"} {
		if d == ok || strings.HasSuffix(d, "."+ok) {
			return true
		}
	}
	return false
}

// scanFixtureTree walks the given roots and returns sorted findings.
func scanFixtureTree(roots ...string) ([]string, error) {
	var found []string
	for _, root := range roots {
		if _, err := os.Stat(root); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if bytes.IndexByte(data, 0) >= 0 {
				// Binary fixtures are not allowed: they cannot be reviewed as text.
				found = append(found, path+": binary file (fixtures must be reviewable text)")
				return nil
			}
			for i, line := range strings.Split(string(data), "\n") {
				for _, r := range fixtureRules {
					if r.re.MatchString(line) {
						found = append(found, fmt.Sprintf("%s:%d: %s", path, i+1, r.name))
					}
				}
				for _, m := range emailRe.FindAllStringSubmatch(line, -1) {
					if !allowedMailDomain(m[1]) {
						found = append(found, fmt.Sprintf("%s:%d: non-example-email", path, i+1))
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(found)
	return found, nil
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// TestAUD01_T1_SyntheticFixturesOnly scans the committed test and evidence
// trees for secret-like values and real-looking e-mail addresses.
func TestAUD01_T1_SyntheticFixturesOnly(t *testing.T) {
	root := moduleRoot(t)
	found, err := scanFixtureTree(filepath.Join(root, "test"), filepath.Join(root, "evidence"))
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("secret-like or non-synthetic content in fixtures/evidence (values withheld):\n%s", strings.Join(found, "\n"))
	}
}

// TestAUD01_T1_FixtureScanNegativeControl proves the scanner detects each
// planted canary and still accepts the permitted synthetic forms.
func TestAUD01_T1_FixtureScanNegativeControl(t *testing.T) {
	dir := t.TempDir()
	// Canaries are assembled at run time so no literal secret exists in source.
	canaries := map[string]string{
		"private-key-block":   "-----BEGIN " + "RSA PRIVATE KEY-----",
		"age-secret-key":      "AGE-SECRET-" + "KEY-" + strings.Repeat("A", 30),
		"sk-style-api-key":    "s" + "k-" + strings.Repeat("a1", 12),
		"aws-access-key-id":   "AK" + "IA" + strings.Repeat("A", 16),
		"github-token":        "gh" + "p_" + strings.Repeat("a", 36),
		"slack-token":         "xo" + "xb-" + strings.Repeat("1", 12),
		"jwt":                 "ey" + "J" + strings.Repeat("a", 12) + ".ey" + "J" + strings.Repeat("b", 12) + "." + strings.Repeat("c", 8),
		"dsn-inline-password": "postgres://" + "user:hunter2" + "@db.internal/app",
		"non-example-email":   "person" + "@" + "gmail" + ".com",
	}
	for rule, canary := range canaries {
		if err := os.WriteFile(filepath.Join(dir, rule+".txt"), []byte("synthetic line\nvalue = "+canary+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "binary.bin"), []byte{0, 1, 2}, 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := scanFixtureTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(found, "\n")
	for rule := range canaries {
		if !strings.Contains(joined, filepath.Join(dir, rule+".txt")+":2: "+rule) {
			t.Errorf("rule %s did not detect its planted canary; findings:\n%s", rule, joined)
		}
	}
	if !strings.Contains(joined, "binary.bin") {
		t.Errorf("binary fixture not rejected; findings:\n%s", joined)
	}
	for _, f := range found {
		for _, c := range canaries {
			if strings.Contains(f, c) {
				t.Errorf("finding leaks matched value: %s", f)
			}
		}
	}

	// Permitted synthetic forms must not be flagged.
	clean := t.TempDir()
	ok := "owner-a@example.com\nowner-b@mail.example.org\ntask-123 risk-free\n" +
		"postgres://postgres@127.0.0.1:5432/postgres\nsha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa\n"
	if err := os.WriteFile(filepath.Join(clean, "ok.txt"), []byte(ok), 0o600); err != nil {
		t.Fatal(err)
	}
	if found, err := scanFixtureTree(clean); err != nil || len(found) != 0 {
		t.Fatalf("false positive on permitted synthetic content: %v %v", found, err)
	}
}
