// Package jwttest signs compact JWTs for tests.
package jwttest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

var enc = base64.RawURLEncoding.EncodeToString

// SignRS256 returns a token with the given payload JSON signed by key.
func SignRS256(t testing.TB, key *rsa.PrivateKey, payload string) string {
	t.Helper()
	in := enc([]byte(`{"alg":"RS256","kid":"k1"}`)) + "." + enc([]byte(payload))
	d := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + enc(sig)
}

// SignES256 returns a token with the given payload JSON signed by key.
func SignES256(t testing.TB, key *ecdsa.PrivateKey, payload string) string {
	t.Helper()
	in := enc([]byte(`{"alg":"ES256","kid":"k1"}`)) + "." + enc([]byte(payload))
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + enc(sig)
}

// RSAKey and ECKey generate throwaway keys.
func RSAKey(t testing.TB) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ECKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
