package jwtpayload

import (
	"crypto"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/poetic-systems/identity-token-demographics/internal/jwttest"
)

var now = time.Unix(1_800_000_000, 0)

func claims(extra string) string {
	return fmt.Sprintf(`{"iss":"https://csp.example","aud":"rp","exp":%d,"A":"x"%s}`, now.Unix()+60, extra)
}

func opts(key crypto.PublicKey) Options {
	return Options{
		Keys:     func(kid, alg string) (crypto.PublicKey, error) { return key, nil },
		Issuer:   "https://csp.example",
		Audience: "rp",
		Now:      func() time.Time { return now },
	}
}

func TestVerify(t *testing.T) {
	rk, ek := jwttest.RSAKey(t), jwttest.ECKey(t)
	for name, tc := range map[string]struct {
		tok string
		key crypto.PublicKey
	}{
		"RS256":     {jwttest.SignRS256(t, rk, claims("")), &rk.PublicKey},
		"ES256":     {jwttest.SignES256(t, ek, claims("")), &ek.PublicKey},
		"aud array": {jwttest.SignRS256(t, rk, strings.Replace(claims(""), `"aud":"rp"`, `"aud":["x","rp"]`, 1)), &rk.PublicKey},
	} {
		var got struct{ A string }
		if err := Verify(tc.tok, opts(tc.key), &got); err != nil || got.A != "x" {
			t.Errorf("%s: got %+v, %v", name, got, err)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	rk, other := jwttest.RSAKey(t), jwttest.RSAKey(t)
	ek := jwttest.ECKey(t)
	good := jwttest.SignRS256(t, rk, claims(""))
	for name, tc := range map[string]struct {
		tok string
		key crypto.PublicKey
	}{
		"wrong key":     {good, &other.PublicKey},
		"alg/key clash": {good, &ek.PublicKey},
		"tampered":      {strings.Replace(good, ".", ".e30", 1), &rk.PublicKey},
		"bad issuer":    {jwttest.SignRS256(t, rk, strings.Replace(claims(""), "csp.example", "evil.example", 1)), &rk.PublicKey},
		"bad audience":  {jwttest.SignRS256(t, rk, strings.Replace(claims(""), `"rp"`, `"other"`, 1)), &rk.PublicKey},
		"expired":       {jwttest.SignRS256(t, rk, strings.Replace(claims(""), fmt.Sprint(now.Unix()+60), fmt.Sprint(now.Unix()-1), 1)), &rk.PublicKey},
		"no exp":        {jwttest.SignRS256(t, rk, `{"iss":"https://csp.example","aud":"rp"}`), &rk.PublicKey},
		"not yet valid": {jwttest.SignRS256(t, rk, claims(fmt.Sprintf(`,"nbf":%d`, now.Unix()+30))), &rk.PublicKey},
		"alg none":      {"eyJhbGciOiJub25lIn0." + strings.Split(good, ".")[1] + ".", &rk.PublicKey},
		"malformed":     {"a.b", &rk.PublicKey},
	} {
		var v map[string]any
		if err := Verify(tc.tok, opts(tc.key), &v); err == nil {
			t.Errorf("%s: verified", name)
		} else if v != nil {
			t.Errorf("%s: v modified", name)
		}
	}
	if err := Verify(good, Options{}, new(map[string]any)); err == nil {
		t.Error("empty Options accepted")
	}
}
