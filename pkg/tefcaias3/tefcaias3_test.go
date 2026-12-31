package tefcaias3

import (
	"crypto"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/poetic-systems/tokendemographics/internal/jwttest"
	"github.com/poetic-systems/tokendemographics/pkg/jwtpayload"
)

var (
	key = jwttest.RSAKey(nil)
	now = time.Unix(1_800_000_000, 0)
	o   = jwtpayload.Options{
		Keys:     func(string, string) (crypto.PublicKey, error) { return &key.PublicKey, nil },
		Issuer:   "https://csp.example",
		Audience: "rp",
		Now:      func() time.Time { return now },
	}
)

// token signs payload, adding the registered claims a valid token needs.
func token(t *testing.T, payload string) string {
	reg := fmt.Sprintf(`{"iss":"https://csp.example","aud":"rp","exp":%d,`, now.Unix()+60)
	return jwttest.SignRS256(t, key, reg+strings.TrimPrefix(strings.TrimSpace(payload), "{"))
}

func TestParseToMap(t *testing.T) {
	c, err := Parse(token(t, `{"given_name":"Mary Ann","family_name":"Smith",
		"birthdate":"1980-02-29","email":"m@example.com","phone_number":"+15555550100",
		"address":{"street_address":"1 Main St","locality":"Reno","region":"NV","postal_code":"89501","country":"US"},
		"tefca_ial2claims_version":"3.0"}`), o)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"given": "Mary Ann", "family": "Smith", "birthDate": "1980-02-29",
		"email": "m@example.com", "phone": "+15555550100", "line": "1 Main St",
		"city": "Reno", "region": "NV", "postal": "89501",
	}
	if got := c.ToMap(); !maps.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if c.Version != "3.0" {
		t.Errorf("version %q", c.Version)
	}
}

func TestToMapFallbacks(t *testing.T) {
	c, err := Parse(token(t, `{"given_name":" ","birthdate":"0000-02-29","address":{"formatted":"2 Oak Ave\r\nReno NV"}}`), o)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"line": "2 Oak Ave"}
	if got := c.ToMap(); !maps.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestParseError(t *testing.T) {
	if _, err := Parse("not-a-jwt", o); err == nil {
		t.Fatal("want error")
	}
	forged := jwttest.SignRS256(t, jwttest.RSAKey(t), `{"iss":"https://csp.example","aud":"rp","exp":`+fmt.Sprint(now.Unix()+60)+`,"given_name":"Evil"}`)
	if c, err := Parse(forged, o); err == nil || len(c.ToMap()) != 0 {
		t.Fatalf("forged token accepted: %+v, %v", c, err)
	}
}
