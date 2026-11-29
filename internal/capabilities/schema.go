// Package capabilities is the PA-05 capability registry: locally reviewed,
// typed, immutable manifest revisions with strict argument schemas, owner
// review pinned to the manifest digest, bot bindings and the broker-side
// resolver that denies unknown, disabled, unreviewed and drifted
// capabilities.
//
// G0 (W0-03a) ships only synthetic mock capabilities (MockCatalog). The
// code-side Catalog is the locally reviewed definition; the DB row is the
// registered revision; a review pins the canonical manifest digest. Any
// difference between the three is drift and denies. Remote annotations,
// descriptions or schemas are never inputs here (PA-05/PA-10: untrusted).
package capabilities

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/dipjyotimetia/personal-agent-os/internal/canonical"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// FieldType is a supported argument field type. Floating point is not
// supported (canonical encoding has no floats; "no floating money").
type FieldType string

const (
	FieldString  FieldType = "string"
	FieldInteger FieldType = "integer"
	FieldBoolean FieldType = "boolean"
)

// Field is one named argument.
type Field struct {
	Name     string
	Type     FieldType
	Required bool
	MaxLen   int   // strings: maximum bytes (>= 1)
	Min, Max int64 // integers: inclusive bounds
}

// Schema is a strict flat object schema: only listed fields, exact names,
// no duplicates, bounded total size.
type Schema struct {
	Fields   []Field
	MaxBytes int
}

// Reasons returned by schema validation (safe codes, no payload).
const (
	ReasonArgsTooLarge = "args_too_large"
	ReasonArgsInvalid  = "args_invalid"
)

// ErrArgs is returned for any argument rejection; Reason is a safe code.
type ErrArgs struct{ Reason string }

func (e *ErrArgs) Error() string { return "capabilities: arguments rejected: " + e.Reason }

var errSchema = errors.New("capabilities: invalid schema")

func validFieldName(n string) bool {
	if n == "" || len(n) > 64 || n[0] < 'a' || n[0] > 'z' {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// Validate checks the schema itself.
func (s Schema) Validate() error {
	if s.MaxBytes < 2 || s.MaxBytes > 64<<10 || len(s.Fields) == 0 || len(s.Fields) > 32 {
		return errSchema
	}
	seen := map[string]bool{}
	for _, f := range s.Fields {
		if !validFieldName(f.Name) || seen[f.Name] {
			return errSchema
		}
		seen[f.Name] = true
		switch f.Type {
		case FieldString:
			if f.MaxLen < 1 || f.MaxLen > s.MaxBytes {
				return errSchema
			}
		case FieldInteger:
			if f.Min > f.Max || f.Min < -canonical.MaxSafeInteger || f.Max > canonical.MaxSafeInteger {
				return errSchema
			}
		case FieldBoolean:
		default:
			return errSchema
		}
	}
	return nil
}

// Document returns the canonical-encodable description of the schema.
func (s Schema) Document() map[string]any {
	fields := make([]any, 0, len(s.Fields))
	for _, f := range s.Fields {
		fd := map[string]any{"name": f.Name, "type": string(f.Type), "required": f.Required}
		switch f.Type {
		case FieldString:
			fd["max_len"] = int64(f.MaxLen)
		case FieldInteger:
			fd["min"], fd["max"] = f.Min, f.Max
		}
		fields = append(fields, fd)
	}
	return map[string]any{"type": "object", "max_bytes": int64(s.MaxBytes), "fields": fields}
}

// Parse strictly validates raw against the schema and returns the
// canonical-encodable argument object. Untrusted input: errors carry only a
// safe reason code.
func (s Schema) Parse(raw []byte) (map[string]any, error) {
	if s.Validate() != nil {
		return nil, &ErrArgs{Reason: ReasonArgsInvalid}
	}
	if len(raw) > s.MaxBytes {
		return nil, &ErrArgs{Reason: ReasonArgsTooLarge}
	}
	if !utf8.Valid(raw) {
		return nil, &ErrArgs{Reason: ReasonArgsInvalid}
	}
	members, err := objectMembers(raw)
	if err != nil {
		return nil, &ErrArgs{Reason: ReasonArgsInvalid}
	}
	byName := make(map[string]Field, len(s.Fields))
	for _, f := range s.Fields {
		byName[f.Name] = f
	}
	out := make(map[string]any, len(members))
	for name, v := range members {
		f, ok := byName[name]
		if !ok {
			return nil, &ErrArgs{Reason: ReasonArgsInvalid}
		}
		val, err := parseField(f, v)
		if err != nil {
			return nil, &ErrArgs{Reason: ReasonArgsInvalid}
		}
		out[name] = val
	}
	for _, f := range s.Fields {
		if _, ok := out[f.Name]; f.Required && !ok {
			return nil, &ErrArgs{Reason: ReasonArgsInvalid}
		}
	}
	return out, nil
}

// objectMembers decodes one JSON object, rejecting duplicates, trailing
// data and non-object values.
func objectMembers(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errSchema
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, errSchema
		}
		k, ok := kt.(string)
		if !ok {
			return nil, errSchema
		}
		if _, dup := out[k]; dup {
			return nil, errSchema
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, errSchema
		}
		out[k] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errSchema
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errSchema
	}
	return out, nil
}

func parseField(f Field, v json.RawMessage) (any, error) {
	t := bytes.TrimSpace(v)
	switch f.Type {
	case FieldString:
		if len(t) == 0 || t[0] != '"' {
			return nil, errSchema
		}
		var s string
		if err := json.Unmarshal(t, &s); err != nil || len(s) > f.MaxLen || !utf8.ValidString(s) {
			return nil, errSchema
		}
		return s, nil
	case FieldInteger:
		str := string(t)
		if str == "" || strings.ContainsAny(str, ".eE+") || (len(str) > 1 && str[0] == '0') ||
			strings.HasPrefix(str, "-0") {
			return nil, errSchema
		}
		n, err := strconv.ParseInt(str, 10, 64)
		if err != nil || n < f.Min || n > f.Max {
			return nil, errSchema
		}
		return n, nil
	case FieldBoolean:
		switch string(t) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return nil, errSchema
}

// Digest returns the canonical digest of a pair of schemas (input, result).
func SchemaDigest(input, result Schema) (contracts.Digest, error) {
	if input.Validate() != nil || result.Validate() != nil {
		return contracts.Digest{}, errSchema
	}
	b, err := canonical.Marshal(map[string]any{"v": int64(canonical.Version), "input": input.Document(), "result": result.Document()})
	if err != nil {
		return contracts.Digest{}, errSchema
	}
	return contracts.SHA256(b), nil
}
