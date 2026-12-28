// Package jwtpayload decodes the claims of a compact JWT.
//
// It does NOT verify the signature. Callers must validate iss, aud, exp and
// the signature before trusting anything decoded here.
package jwtpayload

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Decode unmarshals the payload segment of a compact JWT into v.
func Decode(token string, v any) error {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return errors.New("jwt: want 3 dot-separated segments")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return fmt.Errorf("jwt: payload encoding: %w", err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("jwt: payload json: %w", err)
	}
	return nil
}
