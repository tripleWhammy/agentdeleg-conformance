package jwtutil

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodePartRefusesNoise(t *testing.T) {
	k, err := GenerateKey(HS256)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Sign(k, Claims{"sub": "a"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	for name, bad := range map[string]string{
		"line break in payload": parts[0] + "." + parts[1][:4] + "\n" + parts[1][4:] + "." + parts[2],
		"space in signature":    parts[0] + "." + parts[1] + ". " + parts[2],
		"padded signature":      parts[0] + "." + parts[1] + "." + parts[2] + "=",
	} {
		if _, err := Verify(bad, []PublicKey{k.Public()}); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Verify error = %v, want ErrMalformed", name, err)
		}
	}
	// A signature whose unused trailing bits differ decodes to the same bytes with a lax decoder;
	// it must not verify as the original.
	// A 32-byte HMAC is 43 characters, so the last one carries 2 unused low bits.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	sig := []byte(parts[2])
	i := strings.IndexByte(alphabet, sig[len(sig)-1])
	sig[len(sig)-1] = alphabet[i^1]
	if _, err := Verify(parts[0]+"."+parts[1]+"."+string(sig), []PublicKey{k.Public()}); !errors.Is(err, ErrMalformed) {
		t.Errorf("a signature with altered unused bits: %v, want ErrMalformed", err)
	}
}

func TestVerifyNonStringKIDMatchesNothing(t *testing.T) {
	k, err := GenerateKey(HS256)
	if err != nil {
		t.Fatal(err)
	}
	mac := func(input string) string {
		sig, _ := signInput(HS256, k.Private, []byte(input))
		return b64.EncodeToString(sig)
	}
	input := b64.EncodeToString([]byte(`{"alg":"HS256","kid":7}`)) + "." + b64.EncodeToString([]byte(`{"sub":"x"}`))
	if _, err := Verify(input+"."+mac(input), []PublicKey{k.Public()}); !errors.Is(err, ErrNoMatchingKey) {
		t.Errorf("non-string kid: %v, want ErrNoMatchingKey", err)
	}
}

func TestParseJWKSPaddedMembersAndSkippedAlg(t *testing.T) {
	k, err := GenerateKey(ES256)
	if err != nil {
		t.Fatal(err)
	}
	data, err := JWKS(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(data), `"use":"sig"`, `"use":"sig","extra":{"a":1}`, 1)
	doc = strings.Replace(doc, `"keys":[`, `"keys":[{"kty":"RSA","alg":"RS512","n":"AQ","e":"AQAB"},`, 1)
	got, err := ParseJWKS([]byte(doc))
	if err != nil || len(got) != 1 || got[0].KID != k.KID {
		t.Fatalf("ParseJWKS = %+v, %v", got, err)
	}
	padded := `{"keys":[{"kty":"RSA","kid":"p","n":"AQAB==","e":"AQAB"}]}`
	if got, err := ParseJWKS([]byte(padded)); err != nil || len(got) != 1 {
		t.Errorf("padded member: %+v, %v", got, err)
	}
	if got, err := ParseJWKS([]byte(`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQ"}]}`)); !errors.Is(err, ErrMalformed) || got != nil {
		t.Errorf("exponent 1: %+v, %v; want ErrMalformed", got, err)
	}
}

func TestActWalksClaimsTypedObjects(t *testing.T) {
	c := Claims{"act": Claims{"sub": "b", "act": map[string]any{"sub": "a"}}}
	if d, chain := ActDepth(c), ActChain(c); d != 2 || len(chain) != 2 || chain[0] != "b" || chain[1] != "a" {
		t.Errorf("ActDepth, ActChain = %d, %v", d, chain)
	}
	if d := ActDepth(Claims{"act": map[string]any(nil)}); d != 0 {
		t.Errorf("a nil act object has depth %d", d)
	}
}

func TestPublicOfLiteralKeys(t *testing.T) {
	var nilKey *Key
	if p := nilKey.Public(); p != (PublicKey{}) {
		t.Errorf("nil key Public = %+v", p)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	p := (&Key{Alg: HS256, KID: "h", Private: secret}).Public()
	if b, ok := p.Key.([]byte); !ok || string(b) != string(secret) || p.KID != "h" {
		t.Errorf("HS256 literal Public = %+v", p)
	}
}

func TestVerifyNullKIDIsNoKID(t *testing.T) {
	k, err := GenerateKey(HS256)
	if err != nil {
		t.Fatal(err)
	}
	input := b64.EncodeToString([]byte(`{"alg":"HS256","kid":null}`)) + "." + b64.EncodeToString([]byte(`{"sub":"x"}`))
	sig, _ := signInput(HS256, k.Private, []byte(input))
	if c, err := Verify(input+"."+b64.EncodeToString(sig), []PublicKey{k.Public()}); err != nil || c["sub"] != "x" {
		t.Errorf("null kid: %v, %v", c, err)
	}
}
