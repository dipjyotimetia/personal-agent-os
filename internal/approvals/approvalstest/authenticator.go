// Package approvalstest holds the synthetic WebAuthn-like authenticator and
// signature verifier used by W0-03c tests. It is a test-fake package:
// production code must never import it (internal/archtest). The "public
// key" is a synthetic random HMAC key, not a real credential; G1 replaces
// this with real passkeys verified by a vetted WebAuthn library.
package approvalstest

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"

	"github.com/dipjyotimetia/personal-agent-os/internal/approvals"
)

// Verifier verifies HMAC-SHA256(publicKey, signedData) signatures.
type Verifier struct{}

var errBadSignature = errors.New("approvalstest: bad signature")

// Verify implements approvals.SignatureVerifier.
func (Verifier) Verify(publicKey, signedData, signature []byte) error {
	m := hmac.New(sha256.New, publicKey)
	m.Write(signedData)
	if !hmac.Equal(m.Sum(nil), signature) {
		return errBadSignature
	}
	return nil
}

// Authenticator is a synthetic platform authenticator with one credential.
type Authenticator struct {
	mu           sync.Mutex
	CredentialID []byte
	Key          []byte
	counter      uint32
}

// NewAuthenticator returns an authenticator with a random credential.
func NewAuthenticator() *Authenticator {
	id, key := make([]byte, 16), make([]byte, 32)
	_, _ = rand.Read(id)
	_, _ = rand.Read(key)
	return &Authenticator{CredentialID: id, Key: key}
}

// Options controls how an assertion is (mis)constructed for negative tests.
type Options struct {
	Origin      string // client-reported origin
	RPID        string // RP ID whose hash goes into authenticator data
	Challenge   []byte // challenge to sign (normally opts.Challenge)
	NoUV        bool
	NoUP        bool
	Type        string // default webauthn.get
	CrossOrigin bool
	KeepCounter bool // reuse the previous counter (clone/anomaly)
	WrongKey    bool // sign with a different key
}

// Assert builds an assertion over o.Challenge.
func (a *Authenticator) Assert(o Options) *approvals.Assertion {
	a.mu.Lock()
	if !o.KeepCounter {
		a.counter++
	}
	c := a.counter
	a.mu.Unlock()
	typ := o.Type
	if typ == "" {
		typ = "webauthn.get"
	}
	cd, _ := json.Marshal(map[string]any{"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(o.Challenge),
		"origin": o.Origin, "crossOrigin": o.CrossOrigin})
	rp := sha256.Sum256([]byte(o.RPID))
	ad := make([]byte, 37)
	copy(ad, rp[:])
	flags := byte(approvals.FlagUP | approvals.FlagUV)
	if o.NoUV {
		flags &^= approvals.FlagUV
	}
	if o.NoUP {
		flags &^= approvals.FlagUP
	}
	ad[32] = flags
	binary.BigEndian.PutUint32(ad[33:], c)
	cdh := sha256.Sum256(cd)
	key := a.Key
	if o.WrongKey {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	m := hmac.New(sha256.New, key)
	m.Write(ad)
	m.Write(cdh[:])
	return &approvals.Assertion{CredentialID: append([]byte(nil), a.CredentialID...), ClientDataJSON: cd,
		AuthenticatorData: ad, Signature: m.Sum(nil)}
}
