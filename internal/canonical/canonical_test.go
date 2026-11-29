package canonical

import (
	"errors"
	"testing"
)

// TestPA06_CanonicalEncodingRFC8785Subset checks key ordering, escaping and
// integer rendering against RFC 8785 expected output for the supported
// subset (vectors derived from RFC 8785 section 3.2.2 rules).
func TestPA06_CanonicalEncodingRFC8785Subset(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{"sorted keys", map[string]any{"b": int64(2), "a": int64(1), "A": true, "_": nil}, `{"A":true,"_":null,"a":1,"b":2}`},
		{"nested", map[string]any{"z": []any{int64(1), "x", map[string]any{"k": false}}, "m": map[string]string{"y": "1", "x": "2"}},
			`{"m":{"x":"2","y":"1"},"z":[1,"x",{"k":false}]}`},
		{"escapes", "\"\\\b\f\n\r\t\x01\x1f", `"\"\\\b\f\n\r\t\u0001\u001f"`},
		{"no html escaping", "<>&  é€😀", "\"<>&  é€😀\""},
		{"negative int", int64(-9007199254740991), `-9007199254740991`},
		{"zero", 0, `0`},
		{"empty", map[string]any{}, `{}`},
		{"string list", []string{"b", "a"}, `["b","a"]`},
	}
	for _, c := range cases {
		got, err := Marshal(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if string(got) != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

// TestPA06_CanonicalEncodingRejectsUnsupported: floats, unsafe integers,
// invalid UTF-8, non-ASCII or empty keys and unknown types fail closed.
func TestPA06_CanonicalEncodingRejectsUnsupported(t *testing.T) {
	for name, v := range map[string]any{
		"float":         1.5,
		"unsafe int":    int64(MaxSafeInteger + 1),
		"unsafe neg":    int64(-MaxSafeInteger - 1),
		"bad utf8":      "\xff",
		"non-ascii key": map[string]any{"é": int64(1)},
		"empty key":     map[string]any{"": int64(1)},
		"quote key":     map[string]any{`a"b`: int64(1)},
		"uint":          uint(1),
		"struct":        struct{}{},
		"bytes":         []byte("x"),
	} {
		if _, err := Marshal(v); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: err = %v, want ErrUnsupported", name, err)
		}
	}
	deep := any(int64(1))
	for i := 0; i <= MaxDepth+1; i++ {
		deep = []any{deep}
	}
	if _, err := Marshal(deep); !errors.Is(err, ErrUnsupported) {
		t.Errorf("deep nesting accepted")
	}
}

// TestPA06_CanonicalEncodingDeterministic: map iteration order never
// changes the output.
func TestPA06_CanonicalEncodingDeterministic(t *testing.T) {
	m := map[string]any{}
	for _, k := range []string{"q", "w", "e", "r", "t", "y", "u", "i", "o", "p"} {
		m[k] = k
	}
	first, err := Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		got, _ := Marshal(m)
		if string(got) != string(first) {
			t.Fatalf("non-deterministic: %s vs %s", got, first)
		}
	}
}
