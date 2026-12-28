package tefcaias3

import (
	"encoding/base64"
	"maps"
	"testing"
)

func token(payload string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + e([]byte(payload)) + ".sig"
}

func TestParseToMap(t *testing.T) {
	c, err := Parse(token(`{"iss":"https://csp.example","given_name":"Mary Ann","family_name":"Smith",
		"birthdate":"1980-02-29","email":"m@example.com","phone_number":"+15555550100",
		"address":{"street_address":"1 Main St","locality":"Reno","region":"NV","postal_code":"89501","country":"US"},
		"tefca_ial2claims_version":"3.0"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"given": "Mary Ann", "family": "Smith", "birthDate": "1980-02-29",
		"email": "m@example.com", "phone": "+15555550100", "line": "1 Main St", "zip": "89501",
	}
	if got := c.ToMap(); !maps.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if c.Version != "3.0" {
		t.Errorf("version %q", c.Version)
	}
}

func TestToMapFallbacks(t *testing.T) {
	c, _ := Parse(token(`{"given_name":" ","birthdate":"0000-02-29","address":{"formatted":"2 Oak Ave\r\nReno NV"}}`))
	want := map[string]string{"line": "2 Oak Ave"}
	if got := c.ToMap(); !maps.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestParseError(t *testing.T) {
	if _, err := Parse("not-a-jwt"); err == nil {
		t.Fatal("want error")
	}
}
