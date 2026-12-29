// Package jwtpayload verifies a compact JWT and decodes its claims.
//
// Only RS256 and ES256 are accepted. The caller supplies the key lookup (for
// example from the issuer's JWKS), the expected issuer and the audience.
package jwtpayload

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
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

type registered struct {
	Iss string          `json:"iss"`
	Aud json.RawMessage `json:"aud"`
	Exp *int64          `json:"exp"`
	Nbf *int64          `json:"nbf"`
}

// Verify checks the signature, iss, aud, exp and nbf of a compact JWT, then
// unmarshals its payload into v. v is untouched unless verification succeeds.
func Verify(token string, o Options, v any) error {
	if o.Keys == nil || o.Issuer == "" || o.Audience == "" {
		return errors.New("jwt: Keys, Issuer and Audience are required")
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return errors.New("jwt: want 3 dot-separated segments")
	}
	var hdr struct{ Alg, Kid string }
	if err := decodeSeg(parts[0], &hdr); err != nil {
		return fmt.Errorf("jwt: header: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("jwt: signature encoding: %w", err)
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return fmt.Errorf("jwt: unsupported alg %q", hdr.Alg)
	}
	key, err := o.Keys(hdr.Kid, hdr.Alg)
	if err != nil {
		return fmt.Errorf("jwt: key lookup: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := checkSig(hdr.Alg, key, digest[:], sig); err != nil {
		return err
	}
	var r registered
	if err := decodeSeg(parts[1], &r); err != nil {
		return fmt.Errorf("jwt: payload: %w", err)
	}
	if err := r.check(o); err != nil {
		return err
	}
	return decodeSeg(parts[1], v)
}

func checkSig(alg string, key crypto.PublicKey, digest, sig []byte) error {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if alg == "RS256" && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) == nil {
			return nil
		}
	case *ecdsa.PublicKey:
		// ES256 signatures are r||s, 32 bytes each (RFC 7518 3.4).
		if alg == "ES256" && len(sig) == 64 && ecdsa.Verify(k, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil
		}
	}
	return errors.New("jwt: signature invalid")
}

func (r registered) check(o Options) error {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	t := now()
	if r.Iss != o.Issuer {
		return fmt.Errorf("jwt: issuer %q not accepted", r.Iss)
	}
	if !audMatches(r.Aud, o.Audience) {
		return errors.New("jwt: audience not accepted")
	}
	if r.Exp == nil || !t.Before(time.Unix(*r.Exp, 0).Add(o.Leeway)) {
		return errors.New("jwt: expired or no exp")
	}
	if r.Nbf != nil && t.Add(o.Leeway).Before(time.Unix(*r.Nbf, 0)) {
		return errors.New("jwt: not yet valid")
	}
	return nil
}

// audMatches accepts aud as a string or an array of strings (RFC 7519 4.1.3).
func audMatches(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil {
		return false
	}
	for _, a := range many {
		if a == want {
			return true
		}
	}
	return false
}

func decodeSeg(seg string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}
