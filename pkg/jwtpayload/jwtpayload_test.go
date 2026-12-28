package jwtpayload

import (
	"encoding/base64"
	"testing"
)

func seg(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestDecode(t *testing.T) {
	var got struct{ A string }
	if err := Decode(seg(`{}`)+"."+seg(`{"A":"x"}`)+".sig", &got); err != nil || got.A != "x" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestDecodeErrors(t *testing.T) {
	for _, tok := range []string{"", "a.b", "a.!!!.c", "a." + seg("nope") + ".c"} {
		var v map[string]any
		if err := Decode(tok, &v); err == nil {
			t.Errorf("Decode(%q) = nil error", tok)
		}
	}
}
