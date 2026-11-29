package contracts

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// Validator is implemented by every contract type with invariants.
type Validator interface {
	Validate() error
}

// MaxStrictJSONBytes bounds DecodeStrict input (1 MiB).
const MaxStrictJSONBytes = 1 << 20

// ErrStrictDecode matches (errors.Is) every DecodeStrict rejection.
var ErrStrictDecode = errors.New("contracts: strict decode rejected input")

// StrictDecodeError reports a DecodeStrict rejection with a fixed reason
// only. It never contains payload bytes or member names, so it is safe to
// map to an INVALID DomainError; the underlying decoder error is discarded.
type StrictDecodeError struct{ Reason string }

// Fixed StrictDecodeError reasons.
const (
	ReasonRead       = "read"
	ReasonTooLarge   = "too_large"
	ReasonSyntax     = "syntax_or_schema"
	ReasonValidation = "validation"
)

func (e *StrictDecodeError) Error() string {
	return "contracts: strict decode rejected input: " + e.Reason
}

// Is makes errors.Is(err, ErrStrictDecode) true.
func (e *StrictDecodeError) Is(target error) bool { return target == ErrStrictDecode }

// DecodeStrict decodes exactly one JSON value from r into v and then calls
// v.Validate() if v implements Validator (contracts.md: "Wire schemas
// versioned strict JSON ... reject unknown fields").
//
// It uses encoding/json's Decoder with DisallowUnknownFields and rejects any
// data after the single top-level value. Because the v1 decoder accepts
// duplicate object members (last wins) and matches member names
// case-insensitively, a reflection-guided pre-pass (checkStrictShape)
// additionally rejects duplicate members and any member name that is not an
// exact, case-sensitive match of a field's JSON name. (encoding/json/v2 has
// these semantics natively but requires language version go1.27; the module
// targets go1.26 per ADR-011.) Enum, UUID and Digest UnmarshalText reject
// unknown, empty and zero values. Input above MaxStrictJSONBytes is rejected.
//
// A JSON null for a non-pointer field leaves the zero value, which the
// subsequent Validate call rejects; DecodeStrict must therefore only be used
// with types whose Validate covers every required field.
func DecodeStrict(r io.Reader, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, MaxStrictJSONBytes+1))
	if err != nil {
		return &StrictDecodeError{Reason: ReasonRead}
	}
	if len(data) > MaxStrictJSONBytes {
		return &StrictDecodeError{Reason: ReasonTooLarge}
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return &StrictDecodeError{Reason: ReasonSyntax}
	}
	if !utf8.Valid(data) {
		return &StrictDecodeError{Reason: ReasonSyntax}
	}
	shape := json.NewDecoder(bytes.NewReader(data))
	if err := checkStrictShape(shape, rv.Type().Elem(), 0); err != nil {
		return &StrictDecodeError{Reason: ReasonSyntax}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &StrictDecodeError{Reason: ReasonSyntax}
	}
	if _, err := dec.Token(); err != io.EOF {
		return &StrictDecodeError{Reason: ReasonSyntax}
	}
	if val, ok := v.(Validator); ok {
		if err := val.Validate(); err != nil {
			return &StrictDecodeError{Reason: ReasonValidation}
		}
	}
	return nil
}

const maxStrictDepth = 64

var (
	errShape         = errors.New("strict shape")
	jsonUnmarshalerT = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshalerT = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// checkStrictShape walks one JSON value, guided by Go type t, rejecting
// duplicate members anywhere and, for struct types, any member name that is
// not an exact JSON field name.
func checkStrictShape(dec *json.Decoder, t reflect.Type, depth int) error {
	if depth > maxStrictDepth {
		return errShape
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t != nil && (reflect.PointerTo(t).Implements(jsonUnmarshalerT) || reflect.PointerTo(t).Implements(textUnmarshalerT)) {
		t = nil // custom decoding: check duplicates only
	}
	tok, err := dec.Token()
	if err != nil {
		return errShape
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil // scalar
	}
	switch delim {
	case '[':
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		for dec.More() {
			if err := checkStrictShape(dec, elem, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		if err != nil {
			return errShape
		}
		return nil
	case '{':
		var fields map[string]reflect.Type
		var elem reflect.Type
		if t != nil {
			switch t.Kind() {
			case reflect.Struct:
				fields = jsonFieldTypes(t)
			case reflect.Map:
				elem = t.Elem()
			}
		}
		seen := map[string]struct{}{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return errShape
			}
			key, ok := kt.(string)
			if !ok {
				return errShape
			}
			if _, dup := seen[key]; dup {
				return errShape
			}
			seen[key] = struct{}{}
			next := elem
			if fields != nil {
				ft, ok := fields[key]
				if !ok {
					return errShape // unknown or case-variant member
				}
				next = ft
			}
			if err := checkStrictShape(dec, next, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		if err != nil {
			return errShape
		}
		return nil
	}
	return errShape
}

// jsonFieldTypes returns the exact JSON member names of struct t. Embedded
// (anonymous) fields are not used by contract types and are skipped, so
// their promoted members are rejected as unknown (fail closed).
func jsonFieldTypes(t reflect.Type) map[string]reflect.Type {
	out := make(map[string]reflect.Type, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() || f.Anonymous {
			continue
		}
		name := f.Name
		if tag, ok := f.Tag.Lookup("json"); ok {
			n, _, _ := strings.Cut(tag, ",")
			if n == "-" {
				continue
			}
			if n != "" {
				name = n
			}
		}
		out[name] = f.Type
	}
	return out
}
