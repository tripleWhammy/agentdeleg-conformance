package jwtutil

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strings"
)

type rsaJWK struct {
	Kty string `json:"kty"`
	KID string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type ecJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	KID string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// JWKS encodes public keys as a JWK Set.
func JWKS(keys ...PublicKey) ([]byte, error) {
	entries := make([]any, 0, len(keys))
	for i, k := range keys {
		entry, err := jwk(k)
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", i, err)
		}
		entries = append(entries, entry)
	}
	out, err := json.Marshal(struct {
		Keys []any `json:"keys"`
	}{entries})
	if err != nil {
		return nil, fmt.Errorf("jwtutil: encode JWKS: %w", err)
	}
	return out, nil
}

func jwk(k PublicKey) (any, error) {
	switch k.Alg {
	case RS256:
		p, ok := k.Key.(*rsa.PublicKey)
		if !ok || p == nil || p.N == nil || p.N.Sign() <= 0 || p.E <= 0 {
			return nil, fmt.Errorf("%w: RS256 with a %T key", ErrUnsupported, k.Key)
		}
		return rsaJWK{
			Kty: "RSA", KID: k.KID, Alg: RS256, Use: "sig",
			N: b64.EncodeToString(p.N.Bytes()),
			E: b64.EncodeToString(big.NewInt(int64(p.E)).Bytes()),
		}, nil
	case ES256:
		p, ok := k.Key.(*ecdsa.PublicKey)
		if !ok || p == nil || p.Curve != elliptic.P256() || p.X == nil || p.Y == nil ||
			p.X.Sign() < 0 || p.Y.Sign() < 0 || p.X.BitLen() > 8*ecCoord || p.Y.BitLen() > 8*ecCoord {
			return nil, fmt.Errorf("%w: ES256 with a %T key", ErrUnsupported, k.Key)
		}
		x, y := make([]byte, ecCoord), make([]byte, ecCoord)
		p.X.FillBytes(x)
		p.Y.FillBytes(y)
		return ecJWK{
			Kty: "EC", Crv: "P-256", KID: k.KID, Alg: ES256, Use: "sig",
			X: b64.EncodeToString(x), Y: b64.EncodeToString(y),
		}, nil
	}
	return nil, fmt.Errorf("%w: alg %q has no public JWK", ErrUnsupported, k.Alg)
}

// ParseJWKS decodes a JWK Set.
func ParseJWKS(data []byte) ([]PublicKey, error) {
	var set map[string]json.RawMessage
	if err := json.Unmarshal(data, &set); err != nil || set == nil {
		return nil, fmt.Errorf("%w: JWKS is not a JSON object", ErrMalformed)
	}
	rawKeys, ok := set["keys"]
	if !ok || !startsWith(rawKeys, '[') {
		return nil, fmt.Errorf("%w: JWKS has no keys array", ErrMalformed)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(rawKeys, &entries); err != nil {
		return nil, fmt.Errorf("%w: JWKS keys: %w", ErrMalformed, err)
	}
	out := make([]PublicKey, 0, len(entries))
	for i, raw := range entries {
		var entry map[string]any
		if !startsWith(raw, '{') || json.Unmarshal(raw, &entry) != nil || entry == nil {
			return nil, fmt.Errorf("%w: JWKS entry %d is not an object", ErrMalformed, i)
		}
		k, use, err := parseJWK(entry)
		if err != nil {
			return nil, fmt.Errorf("JWKS entry %d: %w", i, err)
		}
		if use {
			out = append(out, k)
		}
	}
	return out, nil
}

func startsWith(raw json.RawMessage, c byte) bool {
	t := bytes.TrimLeft(raw, " \t\r\n")
	return len(t) > 0 && t[0] == c
}

// parseJWK decodes one entry; use is false for an entry this package skips.
func parseJWK(entry map[string]any) (k PublicKey, use bool, err error) {
	kty, _ := entry["kty"].(string)
	var want string
	switch kty {
	case "RSA":
		want = RS256
	case "EC":
		if crv, _ := entry["crv"].(string); crv != "P-256" {
			return PublicKey{}, false, nil
		}
		want = ES256
	default:
		return PublicKey{}, false, nil
	}
	if a, has := entry["alg"]; has {
		if s, _ := a.(string); s != want {
			return PublicKey{}, false, nil
		}
	}
	kid, _ := entry["kid"].(string)
	k = PublicKey{Alg: want, KID: kid}
	if kty == "RSA" {
		n, err := member(entry, "n")
		if err != nil {
			return PublicKey{}, false, err
		}
		e, err := member(entry, "e")
		if err != nil {
			return PublicKey{}, false, err
		}
		nn, ee := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e)
		if nn.Sign() == 0 || !ee.IsInt64() || ee.Int64() < 2 || ee.Int64() > math.MaxInt32 {
			return PublicKey{}, false, fmt.Errorf("%w: RSA modulus or exponent out of range", ErrMalformed)
		}
		k.Key = &rsa.PublicKey{N: nn, E: int(ee.Int64())}
		return k, true, nil
	}
	x, err := member(entry, "x")
	if err != nil {
		return PublicKey{}, false, err
	}
	y, err := member(entry, "y")
	if err != nil {
		return PublicKey{}, false, err
	}
	if len(x) > ecCoord || len(y) > ecCoord {
		return PublicKey{}, false, fmt.Errorf("%w: EC coordinate longer than %d bytes", ErrMalformed, ecCoord)
	}
	point := make([]byte, 1+2*ecCoord)
	point[0] = 4 // uncompressed
	copy(point[1+ecCoord-len(x):1+ecCoord], x)
	copy(point[1+2*ecCoord-len(y):], y)
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return PublicKey{}, false, fmt.Errorf("%w: EC point is not on P-256", ErrMalformed)
	}
	k.Key = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	return k, true, nil
}

// member decodes a base64url key member; trailing padding, which some servers add, is accepted.
func member(entry map[string]any, name string) ([]byte, error) {
	s, ok := entry[name].(string)
	if !ok || s == "" {
		return nil, fmt.Errorf("%w: missing %q", ErrMalformed, name)
	}
	b, err := decodePart(strings.TrimRight(s, "="))
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %w", ErrMalformed, name, err)
	}
	return b, nil
}
