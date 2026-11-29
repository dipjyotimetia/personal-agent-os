package contracts

import "errors"

// ErrInvalidEnum is returned for unknown or empty enum values. There is no
// fallback value for any enum (PA-01: unknown enum rejected).
var ErrInvalidEnum = errors.New("contracts: invalid enum value")

func enumValid[T ~string](v T, all []T) bool {
	for _, a := range all {
		if v == a {
			return true
		}
	}
	return false
}

func enumParse[T ~string](b []byte, all []T) (T, error) {
	v := T(b)
	if !enumValid(v, all) {
		var zero T
		return zero, ErrInvalidEnum
	}
	return v, nil
}

func enumMarshal[T ~string](v T, all []T) ([]byte, error) {
	if !enumValid(v, all) {
		return nil, ErrInvalidEnum
	}
	return []byte(v), nil
}
