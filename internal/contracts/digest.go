package contracts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// Digest is a SHA-256 digest (contracts.md: bytea length 32). The zero value
// is invalid. Text form is exactly 64 lower-case hex characters.
type Digest [32]byte

// ErrInvalidDigest is returned for zero or malformed digests.
var ErrInvalidDigest = errors.New("contracts: invalid digest")

// SHA256 returns the digest of b.
func SHA256(b []byte) Digest { return Digest(sha256.Sum256(b)) }

// IsZero reports whether d is the zero digest.
func (d Digest) IsZero() bool { return d == Digest{} }

// Validate rejects the zero digest.
func (d Digest) Validate() error {
	if d.IsZero() {
		return ErrInvalidDigest
	}
	return nil
}

// String returns lower-case hex.
func (d Digest) String() string { return hex.EncodeToString(d[:]) }

// MarshalText encodes a non-zero digest as lower-case hex.
func (d Digest) MarshalText() ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	hex.Encode(out, d[:])
	return out, nil
}

// UnmarshalText accepts exactly 64 lower-case hex characters of a non-zero digest.
func (d *Digest) UnmarshalText(b []byte) error {
	if len(b) != 64 {
		return ErrInvalidDigest
	}
	var v Digest
	for i := 0; i < 32; i++ {
		hi, ok1 := lowerHex(b[2*i])
		lo, ok2 := lowerHex(b[2*i+1])
		if !ok1 || !ok2 {
			return ErrInvalidDigest
		}
		v[i] = hi<<4 | lo
	}
	if err := v.Validate(); err != nil {
		return err
	}
	*d = v
	return nil
}
