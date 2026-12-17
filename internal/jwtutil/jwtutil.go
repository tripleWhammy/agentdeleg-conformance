// Package jwtutil builds, signs and parses JWTs with the standard library only, including the
// deliberately malformed ones the adversarial tests send.
package jwtutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

// Algorithms.
const (
	RS256 = "RS256"
	ES256 = "ES256"
	HS256 = "HS256"
)

// Errors.
var (
	ErrMalformed     = errors.New("jwtutil: malformed token")
	ErrSignature     = errors.New("jwtutil: signature does not verify")
	ErrActTooDeep    = errors.New("jwtutil: act chain deeper than the cap")
	ErrUnsupported   = errors.New("jwtutil: unsupported algorithm or key")
	ErrNoMatchingKey = errors.New("jwtutil: no key matches the token")
)

// Claims is a JWT payload.
type Claims map[string]any

// Key is a signing key.
type Key struct {
	Alg     string // RS256, ES256 or HS256
	KID     string
	Private any // *rsa.PrivateKey, *ecdsa.PrivateKey or []byte
}

// PublicKey is a verification key.
type PublicKey struct {
	Alg string
	KID string
	Key any // *rsa.PublicKey, *ecdsa.PublicKey or []byte
}

const (
	rsaBits   = 2048
	hmacBytes = 32
	kidBytes  = 8 // 16 hex characters
	ecCoord   = 32
)

// GenerateKey makes a new key for alg with a random KID.
func GenerateKey(alg string) (*Key, error) {
	var private any
	switch alg {
	case RS256:
		k, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			return nil, fmt.Errorf("jwtutil: generate RSA key: %w", err)
		}
		private = k
	case ES256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("jwtutil: generate EC key: %w", err)
		}
		private = k
	case HS256:
		b := make([]byte, hmacBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("jwtutil: generate HMAC secret: %w", err)
		}
		private = b
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupported, alg)
	}
	kid := make([]byte, kidBytes)
	if _, err := rand.Read(kid); err != nil {
		return nil, fmt.Errorf("jwtutil: generate kid: %w", err)
	}
	return &Key{Alg: alg, KID: hex.EncodeToString(kid), Private: private}, nil
}

// Public returns the verification half of k.
func (k *Key) Public() PublicKey {
	if k == nil {
		return PublicKey{}
	}
	pub := PublicKey{Alg: k.Alg, KID: k.KID}
	switch p := k.Private.(type) {
	case *rsa.PrivateKey:
		if p != nil {
			pub.Key = &p.PublicKey
		}
	case *ecdsa.PrivateKey:
		if p != nil {
			pub.Key = &p.PublicKey
		}
	case []byte:
		pub.Key = append([]byte(nil), p...)
	}
	return pub
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	KID string `json:"kid,omitempty"`
}

// Sign returns a compact JWS of claims.
func Sign(k *Key, claims Claims) (string, error) {
	if k == nil {
		return "", fmt.Errorf("%w: nil key", ErrUnsupported)
	}
	if !privateMatches(k.Alg, k.Private) {
		return "", fmt.Errorf("%w: alg %q with a %T key", ErrUnsupported, k.Alg, k.Private)
	}
	hj, err := json.Marshal(jwtHeader{Alg: k.Alg, Typ: "JWT", KID: k.KID})
	if err != nil {
		return "", fmt.Errorf("jwtutil: encode header: %w", err)
	}
	pj, err := encodeClaims(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hj) + "." + b64.EncodeToString(pj)
	sig, err := signInput(k.Alg, k.Private, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

func encodeClaims(claims Claims) ([]byte, error) {
	if claims == nil {
		return []byte("{}"), nil
	}
	pj, err := json.Marshal(map[string]any(claims))
	if err != nil {
		return nil, fmt.Errorf("jwtutil: encode claims: %w", err)
	}
	return pj, nil
}

// privateMatches reports whether private is a usable signing key for alg.
func privateMatches(alg string, private any) bool {
	switch alg {
	case RS256:
		p, ok := private.(*rsa.PrivateKey)
		return ok && p != nil && p.N != nil
	case ES256:
		p, ok := private.(*ecdsa.PrivateKey)
		return ok && p != nil && p.Curve == elliptic.P256() && p.D != nil
	case HS256:
		_, ok := private.([]byte)
		return ok
	}
	return false
}

func signInput(alg string, private any, input []byte) ([]byte, error) {
	sum := sha256.Sum256(input)
	switch alg {
	case RS256:
		sig, err := rsa.SignPKCS1v15(rand.Reader, private.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		if err != nil {
			return nil, fmt.Errorf("%w: RS256 sign: %w", ErrUnsupported, err)
		}
		return sig, nil
	case ES256:
		r, s, err := ecdsa.Sign(rand.Reader, private.(*ecdsa.PrivateKey), sum[:])
		if err != nil {
			return nil, fmt.Errorf("%w: ES256 sign: %w", ErrUnsupported, err)
		}
		sig := make([]byte, 2*ecCoord)
		r.FillBytes(sig[:ecCoord])
		s.FillBytes(sig[ecCoord:])
		return sig, nil
	case HS256:
		mac := hmac.New(sha256.New, private.([]byte))
		mac.Write(input)
		return mac.Sum(nil), nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnsupported, alg)
}

// Parse decodes a compact token without verifying it.
func Parse(token string) (header map[string]any, claims Claims, err error) {
	h, c, _, _, err := split(token)
	if err != nil {
		return nil, nil, err
	}
	return h, c, nil
}

// split parses token and also returns the signing input and the decoded signature.
func split(token string) (header map[string]any, claims Claims, input string, sig []byte, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, "", nil, fmt.Errorf("%w: %d parts, want 3", ErrMalformed, len(parts))
	}
	header, err = decodeObject(parts[0], "header")
	if err != nil {
		return nil, nil, "", nil, err
	}
	payload, err := decodeObject(parts[1], "payload")
	if err != nil {
		return nil, nil, "", nil, err
	}
	if parts[2] != "" {
		sig, err = decodePart(parts[2])
		if err != nil {
			return nil, nil, "", nil, fmt.Errorf("%w: signature: %w", ErrMalformed, err)
		}
	}
	return header, Claims(payload), parts[0] + "." + parts[1], sig, nil
}

func decodeObject(part, what string) (map[string]any, error) {
	data, err := decodePart(part)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrMalformed, what, err)
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("%w: %s is not a JSON object: %w", ErrMalformed, what, err)
	}
	if obj == nil { // JSON null
		return nil, fmt.Errorf("%w: %s is not a JSON object", ErrMalformed, what)
	}
	return obj, nil
}

// b64 is base64url without padding; Strict refuses non-canonical trailing bits, so one value has
// one encoding.
var b64 = base64.RawURLEncoding.Strict()

// decodePart decodes one base64url part, refusing padding and every byte outside the alphabet
// (the standard decoder silently skips line breaks).
func decodePart(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty part")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return nil, fmt.Errorf("byte %q at %d is not base64url without padding", c, i)
		}
	}
	return b64.DecodeString(s)
}

// Verify checks the signature of token against keys and returns its claims.
func Verify(token string, keys []PublicKey) (Claims, error) {
	header, claims, input, sig, err := split(token)
	if err != nil {
		return nil, err
	}
	alg, _ := header["alg"].(string)
	if alg == "none" {
		return nil, fmt.Errorf("%w: alg none", ErrSignature)
	}
	if len(sig) == 0 {
		return nil, fmt.Errorf("%w: empty signature", ErrSignature)
	}
	kidValue := header["kid"]
	hasKID := kidValue != nil // a null kid is no kid
	kid, kidIsString := kidValue.(string)
	matched := false
	for _, k := range keys {
		if k.Alg != alg {
			continue
		}
		if hasKID && (!kidIsString || (kid != "" && k.KID != kid)) {
			continue
		}
		matched = true
		if verifyInput(k, []byte(input), sig) {
			return claims, nil
		}
	}
	if !matched {
		return nil, fmt.Errorf("%w: alg %q", ErrNoMatchingKey, alg)
	}
	return nil, ErrSignature
}

func verifyInput(k PublicKey, input, sig []byte) bool {
	sum := sha256.Sum256(input)
	switch k.Alg {
	case RS256:
		p, ok := k.Key.(*rsa.PublicKey)
		if !ok || p == nil || p.N == nil {
			return false
		}
		return rsa.VerifyPKCS1v15(p, crypto.SHA256, sum[:], sig) == nil
	case ES256:
		p, ok := k.Key.(*ecdsa.PublicKey)
		if !ok || p == nil || p.Curve != elliptic.P256() || p.X == nil || p.Y == nil || len(sig) != 2*ecCoord {
			return false
		}
		r := new(big.Int).SetBytes(sig[:ecCoord])
		s := new(big.Int).SetBytes(sig[ecCoord:])
		return ecdsa.Verify(p, sum[:], r, s)
	case HS256:
		secret, ok := k.Key.([]byte)
		if !ok {
			return false
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write(input)
		return hmac.Equal(mac.Sum(nil), sig)
	}
	return false
}

// AlgNone returns an unsigned token whose header says alg "none".
func AlgNone(claims Claims) (string, error) {
	pj, err := encodeClaims(claims)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + b64.EncodeToString(pj) + ".", nil
}

// StripSignature returns token with an empty signature part.
func StripSignature(token string) (string, error) {
	_, _, input, _, err := split(token)
	if err != nil {
		return "", err
	}
	return input + ".", nil
}

// NestedAct builds an act claim; subs[0] is the current (outermost) actor.
func NestedAct(subs []string) (map[string]any, error) {
	if len(subs) == 0 {
		return nil, fmt.Errorf("%w: no actors", ErrMalformed)
	}
	if len(subs) > safety.MaxActDepth {
		return nil, fmt.Errorf("%w: %d actors, cap %d", ErrActTooDeep, len(subs), safety.MaxActDepth)
	}
	var act map[string]any
	for i := len(subs) - 1; i >= 0; i-- {
		obj := map[string]any{"sub": subs[i]}
		if act != nil {
			obj["act"] = act
		}
		act = obj
	}
	return act, nil
}

// ActDepth returns how deep the act chain of claims is; 0 when there is none.
func ActDepth(claims Claims) int {
	depth := 0
	for obj, ok := asObject(claims["act"]); ok; obj, ok = asObject(obj["act"]) {
		depth++
	}
	return depth
}

// ActChain returns the sub of every actor in claims, current actor first.
func ActChain(claims Claims) []string {
	var chain []string
	for obj, ok := asObject(claims["act"]); ok; obj, ok = asObject(obj["act"]) {
		sub, _ := obj["sub"].(string)
		chain = append(chain, sub)
	}
	return chain
}

// asObject reports whether v is a JSON object (as decoded, or built with Claims).
func asObject(v any) (map[string]any, bool) {
	switch o := v.(type) {
	case map[string]any:
		return o, o != nil
	case Claims:
		return o, o != nil
	}
	return nil, false
}
