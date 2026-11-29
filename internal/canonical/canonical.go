// Package canonical is the versioned canonical JSON encoding used for
// immutable digests (PA-06 action digest, PA-18 audit row hash).
//
// It implements a strict subset of RFC 8785 (JSON Canonicalization Scheme)
// chosen so that the subset is exactly RFC 8785 conformant output:
//
//   - values: null, true/false, integers, strings, arrays and objects;
//   - integers only, |n| <= 2^53-1 (I-JSON safe range). Floating point is
//     not supported at all ("no floating money"), so the ECMAScript number
//     serialization of RFC 8785 reduces to plain decimal integers;
//   - object member names are restricted to printable ASCII without '"' and
//     '\\' (0x20-0x7e) so that RFC 8785 UTF-16 code-unit ordering equals
//     byte ordering; duplicate names are impossible (Go maps);
//   - strings must be valid UTF-8; escaping follows RFC 8785 / ECMAScript
//     JSON.stringify: '"' and '\\' escaped, U+0008/0009/000A/000C/000D as
//     \b \t \n \f \r, other controls below U+0020 as \u00xx (lower-case
//     hex), everything else literal UTF-8 (including '<', '>', '&', U+2028).
//
// Version is part of every digest preimage that uses this package (the
// caller stores it next to the digest), so a future encoding change is a
// new version, never a silent reinterpretation.
//
// This package is standard-library only and has no I/O.
package canonical

import (
	"errors"
	"slices"
	"strconv"
	"unicode/utf8"
)

// Version is the canonical encoding version implemented here.
const Version = 1

// MaxSafeInteger is 2^53-1, the largest integer exactly representable in
// IEEE 754 double precision (RFC 8785 / I-JSON interoperability bound).
const MaxSafeInteger = 1<<53 - 1

// MaxDepth bounds nesting.
const MaxDepth = 32

// ErrUnsupported is returned for values outside the supported subset.
var ErrUnsupported = errors.New("canonical: value outside supported RFC 8785 subset")

// Marshal returns the canonical encoding of v. Supported Go types: nil,
// bool, string, int, int32, int64, map[string]any, map[string]string,
// []any, []string. Anything else is ErrUnsupported (fail closed).
func Marshal(v any) ([]byte, error) {
	var b []byte
	b, err := appendValue(b, v, 0)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func appendValue(b []byte, v any, depth int) ([]byte, error) {
	if depth > MaxDepth {
		return nil, ErrUnsupported
	}
	switch x := v.(type) {
	case nil:
		return append(b, "null"...), nil
	case bool:
		if x {
			return append(b, "true"...), nil
		}
		return append(b, "false"...), nil
	case string:
		return appendString(b, x)
	case int:
		return appendInt(b, int64(x))
	case int32:
		return appendInt(b, int64(x))
	case int64:
		return appendInt(b, x)
	case []string:
		b = append(b, '[')
		for i, s := range x {
			if i > 0 {
				b = append(b, ',')
			}
			var err error
			if b, err = appendString(b, s); err != nil {
				return nil, err
			}
		}
		return append(b, ']'), nil
	case []any:
		b = append(b, '[')
		for i, e := range x {
			if i > 0 {
				b = append(b, ',')
			}
			var err error
			if b, err = appendValue(b, e, depth+1); err != nil {
				return nil, err
			}
		}
		return append(b, ']'), nil
	case map[string]string:
		m := make(map[string]any, len(x))
		for k, s := range x {
			m[k] = s
		}
		return appendObject(b, m, depth)
	case map[string]any:
		return appendObject(b, x, depth)
	}
	return nil, ErrUnsupported
}

func appendObject(b []byte, m map[string]any, depth int) ([]byte, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		if !validKey(k) {
			return nil, ErrUnsupported
		}
		keys = append(keys, k)
	}
	slices.Sort(keys) // bytewise == UTF-16 order for the restricted key alphabet
	b = append(b, '{')
	for i, k := range keys {
		if i > 0 {
			b = append(b, ',')
		}
		var err error
		if b, err = appendString(b, k); err != nil {
			return nil, err
		}
		b = append(b, ':')
		if b, err = appendValue(b, m[k], depth+1); err != nil {
			return nil, err
		}
	}
	return append(b, '}'), nil
}

func validKey(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func appendInt(b []byte, n int64) ([]byte, error) {
	if n > MaxSafeInteger || n < -MaxSafeInteger {
		return nil, ErrUnsupported
	}
	return strconv.AppendInt(b, n, 10), nil
}

const hexdigits = "0123456789abcdef"

func appendString(b []byte, s string) ([]byte, error) {
	if !utf8.ValidString(s) {
		return nil, ErrUnsupported
	}
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b = append(b, '\\', '"')
		case '\\':
			b = append(b, '\\', '\\')
		case '\b':
			b = append(b, '\\', 'b')
		case '\t':
			b = append(b, '\\', 't')
		case '\n':
			b = append(b, '\\', 'n')
		case '\f':
			b = append(b, '\\', 'f')
		case '\r':
			b = append(b, '\\', 'r')
		default:
			if c < 0x20 {
				b = append(b, '\\', 'u', '0', '0', hexdigits[c>>4], hexdigits[c&0xf])
			} else {
				b = append(b, c)
			}
		}
	}
	return append(b, '"'), nil
}
