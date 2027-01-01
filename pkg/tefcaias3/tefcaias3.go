// Package tefcaias3 extracts patient demographics from the IAL2 Claims Token
// defined by the TEFCA Individual Access Services (IAS) SOP, Tables 2 and 3
// (v3.0, June 2026).
//
// Keys match those in patientmatchingorg-3m4p1 (issue #6). Fields the SOP
// does not require, or that need an unspecified split, are not mapped:
// middle_name, suffix, gender and historical_address.
package tefcaias3

import (
	"strings"

	"github.com/poetic-systems/tokendemographics/pkg/jwtpayload"
)

// Claims holds the demographic claims of an IAL2 Claims Token body.
type Claims struct {
	GivenName   string  `json:"given_name"`
	FamilyName  string  `json:"family_name"`
	Birthdate   string  `json:"birthdate"`
	Email       string  `json:"email"`
	PhoneNumber string  `json:"phone_number"`
	Address     Address `json:"address"`
	// Version is tefca_ial2claims_version; the SOP defaults it to "1.0".
	Version string `json:"tefca_ial2claims_version"`
}

// Address is the OIDC Core 5.1.1 address object (SOP Table 3).
type Address struct {
	Formatted     string `json:"formatted"`
	StreetAddress string `json:"street_address"`
	Locality      string `json:"locality"`
	Region        string `json:"region"`
	PostalCode    string `json:"postal_code"`
}

// Parse verifies a compact IAL2 token (signature, iss, aud, exp, nbf; see
// jwtpayload.Options) and decodes its claims. Nothing is returned from a token
// that fails verification.
func Parse(token string, o jwtpayload.Options) (Claims, error) {
	var c Claims
	if err := jwtpayload.Verify(token, o, &c); err != nil {
		return Claims{}, err
	}
	return c, nil
}

// ToMap returns the demographics keyed for patientmatchingorg-3m4p1.
// Absent or blank claims are omitted. The SOP requires a full YYYY-MM-DD
// birthdate, but a partial one is dropped rather than passed on.
func (c Claims) ToMap() map[string]string {
	m := map[string]string{}
	set := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			m[k] = v
		}
	}
	set("given", c.GivenName)
	set("family", c.FamilyName)
	if len(c.Birthdate) == len("2006-01-02") && !strings.HasPrefix(c.Birthdate, "0000") {
		set("birthDate", c.Birthdate)
	}
	set("email", c.Email)
	set("phone", c.PhoneNumber)
	set("line", c.Address.line())
	set("city", c.Address.Locality)
	set("region", c.Address.Region)
	set("postal", c.Address.PostalCode)
	return m
}

// line prefers street_address, else the first line of formatted.
func (a Address) line() string {
	if strings.TrimSpace(a.StreetAddress) != "" {
		return a.StreetAddress
	}
	first, _, _ := strings.Cut(strings.ReplaceAll(a.Formatted, "\r\n", "\n"), "\n")
	return first
}
