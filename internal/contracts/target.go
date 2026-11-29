package contracts

import (
	"errors"
	"strconv"
	"strings"
)

// ErrInvalidTarget is returned for any non-normalized or disallowed target.
var ErrInvalidTarget = errors.New("contracts: invalid target")

// Target is an exact, normalized, typed external operation target
// (contracts.md: "Target normalized exact typed origin/resource/path/method/op,
// no arbitrary model endpoints"). Targets are compared by exact equality;
// there is no wildcard, prefix or pattern semantics.
//
// Normal form, enforced by Validate:
//   - Origin: "https://" + lower-case DNS host [+ ":" + port]. HTTPS only (no
//     loopback/http exception: tests use synthetic https origins and fakes).
//     No userinfo, path, query or fragment. Port 1-65535, no leading zero,
//     and 443 must be omitted. IP literals and trailing dots are rejected.
//   - Path: starts with "/", only RFC 3986 unreserved characters, "/" and
//     upper-case percent escapes of reserved bytes; no empty, "." or ".."
//     segments, no encoded "/", "." or unreserved bytes, no query/fragment.
//   - Method: GET, POST, PUT, PATCH or DELETE.
//   - Operation: dotted lower-case identifier, e.g. "calendar.events.insert".
//   - ResourceID: optional; if set, 1-256 chars of [A-Za-z0-9._:@/-].
type Target struct {
	Origin     string `json:"origin"`
	Path       string `json:"path"`
	Method     string `json:"method"`
	Operation  string `json:"operation"`
	ResourceID string `json:"resource_id,omitempty"`
}

const (
	maxPathLen       = 2048
	maxOperationLen  = 128
	maxResourceIDLen = 256
	maxHostLen       = 253
)

// AllowedMethods lists the only HTTP methods a Target may name.
func AllowedMethods() []string { return []string{"GET", "POST", "PUT", "PATCH", "DELETE"} }

// Validate enforces the normal form documented on Target.
func (t Target) Validate() error {
	if !validOrigin(t.Origin) || !validPath(t.Path) || !enumValid(t.Method, AllowedMethods()) ||
		!validOperation(t.Operation) || !validResourceID(t.ResourceID) {
		return ErrInvalidTarget
	}
	return nil
}

func validOrigin(o string) bool {
	rest, ok := strings.CutPrefix(o, "https://")
	if !ok || rest == "" {
		return false
	}
	host, port, hasPort := strings.Cut(rest, ":")
	if hasPort {
		if port == "" || port[0] == '0' || len(port) > 5 {
			return false
		}
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return false
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || n == 443 {
			return false
		}
	}
	return validHost(host)
}

func validHost(h string) bool {
	if h == "" || len(h) > maxHostLen {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// Reject numeric top-level label: excludes IPv4 literals and numeric
	// forms that resolvers may reinterpret as addresses.
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

func isUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func upperHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func validPath(p string) bool {
	if p == "" || p[0] != '/' || len(p) > maxPathLen {
		return false
	}
	if p == "/" {
		return true
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case isUnreserved(c) || c == '/':
		case c == '%':
			if i+2 >= len(p) {
				return false
			}
			hi, ok1 := upperHex(p[i+1])
			lo, ok2 := upperHex(p[i+2])
			if !ok1 || !ok2 {
				return false
			}
			b := hi<<4 | lo
			if isUnreserved(b) || b == '/' {
				return false // must not be encoded in normal form
			}
			i += 2
		default:
			return false
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validOperation(op string) bool {
	if op == "" || len(op) > maxOperationLen {
		return false
	}
	for _, part := range strings.Split(op, ".") {
		if part == "" || part[0] < 'a' || part[0] > 'z' {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
				return false
			}
		}
	}
	return true
}

func validResourceID(r string) bool {
	if r == "" {
		return true
	}
	if len(r) > maxResourceIDLen {
		return false
	}
	for i := 0; i < len(r); i++ {
		c := r[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == ':' || c == '@' || c == '/' || c == '-') {
			return false
		}
	}
	return true
}
