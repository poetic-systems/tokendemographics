// Package jwtpayload verifies a compact JWT and decodes its claims.
//
// Signature and claim checks are delegated to go-jose. Only RS256 and ES256 are accepted. The caller supplies the key lookup (for
// example from the issuer's JWKS), the expected issuer and the audience.
package jwtpayload

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// KeyFunc returns the public key for a token's key id and algorithm.
type KeyFunc func(kid, alg string) (crypto.PublicKey, error)

// Options configure Verify. Keys, Issuer and Audience are required.
type Options struct {
	Keys     KeyFunc
	Issuer   string
	Audience string
	Leeway   time.Duration    // clock skew allowed on exp and nbf
	Now      func() time.Time // defaults to time.Now
}

// Verify checks the signature, iss, aud, exp and nbf of a compact JWT, then
// unmarshals its payload into v. v is untouched unless verification succeeds.
func Verify(token string, o Options, v any) error {
	if o.Keys == nil || o.Issuer == "" || o.Audience == "" {
		return errors.New("jwt: Keys, Issuer and Audience are required")
	}
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		return fmt.Errorf("jwt: %w", err)
	}
	if len(tok.Headers) != 1 {
		return errors.New("jwt: want exactly one signature")
	}
	h := tok.Headers[0]
	key, err := o.Keys(h.KeyID, h.Algorithm)
	if err != nil {
		return fmt.Errorf("jwt: key lookup: %w", err)
	}
	var std jwt.Claims
	var raw json.RawMessage
	if err := tok.Claims(key, &std, &raw); err != nil {
		return fmt.Errorf("jwt: %w", err)
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if std.Expiry == nil {
		return errors.New("jwt: no exp")
	}
	want := jwt.Expected{Issuer: o.Issuer, AnyAudience: jwt.Audience{o.Audience}, Time: now()}
	if err := std.ValidateWithLeeway(want, o.Leeway); err != nil {
		return fmt.Errorf("jwt: %w", err)
	}
	return json.Unmarshal(raw, v)
}
