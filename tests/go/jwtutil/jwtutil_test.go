// Black-box tests of internal/jwtutil (bead B06).
package jwtutil_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

var b64 = base64.RawURLEncoding

var (
	keyOnce sync.Once
	keys    map[string]*jwtutil.Key // one key per algorithm, generated once (RSA is slow)
	keyErr  error
)

func key(t *testing.T, alg string) *jwtutil.Key {
	t.Helper()
	keyOnce.Do(func() {
		keys = map[string]*jwtutil.Key{}
		for _, a := range []string{jwtutil.RS256, jwtutil.ES256, jwtutil.HS256} {
			k, err := jwtutil.GenerateKey(a)
			if err != nil {
				keyErr = err
				return
			}
			if k == nil {
				keyErr = errors.New("GenerateKey returned nil and no error")
				return
			}
			keys[a] = k
		}
	})
	if keyErr != nil {
		t.Fatalf("GenerateKey: %v", keyErr)
	}
	return keys[alg]
}

func newKey(t *testing.T, alg string) *jwtutil.Key {
	t.Helper()
	k, err := jwtutil.GenerateKey(alg)
	if err != nil || k == nil {
		t.Fatalf("GenerateKey(%s) = %v, %v", alg, k, err)
	}
	return k
}

func sign(t *testing.T, k *jwtutil.Key, c jwtutil.Claims) string {
	t.Helper()
	tok, err := jwtutil.Sign(k, c)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return tok
}

// raw builds a compact token from JSON texts and a signature, without the package under test.
func raw(header, payload string, sig []byte) string {
	return b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(payload)) + "." + b64.EncodeToString(sig)
}

func claims() jwtutil.Claims {
	return jwtutil.Claims{
		"iss": "http://127.0.0.1:40001", "sub": "user-1", "aud": []any{"http://127.0.0.1:40002"},
		"exp": float64(1900000000), "scope": "read write", "act": map[string]any{"sub": "agent-a"},
	}
}

var kidPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

func TestGenerateKey(t *testing.T) {
	for _, alg := range []string{jwtutil.RS256, jwtutil.ES256, jwtutil.HS256} {
		k := newKeyOrShared(t, alg)
		if k.Alg != alg {
			t.Errorf("%s: Alg = %q", alg, k.Alg)
		}
		if !kidPattern.MatchString(k.KID) {
			t.Errorf("%s: KID = %q, want 16 lower-case hex characters", alg, k.KID)
		}
		switch alg {
		case jwtutil.RS256:
			p, ok := k.Private.(*rsa.PrivateKey)
			if !ok || p.N.BitLen() != 2048 {
				t.Errorf("RS256: Private = %T, want a 2048-bit *rsa.PrivateKey", k.Private)
			}
		case jwtutil.ES256:
			p, ok := k.Private.(*ecdsa.PrivateKey)
			if !ok || p.Curve != elliptic.P256() {
				t.Errorf("ES256: Private = %T, want a P-256 *ecdsa.PrivateKey", k.Private)
			}
		case jwtutil.HS256:
			p, ok := k.Private.([]byte)
			if !ok || len(p) != 32 {
				t.Errorf("HS256: Private = %T, want 32 bytes", k.Private)
			}
		}
	}
	a, b := newKey(t, jwtutil.HS256), newKey(t, jwtutil.HS256)
	if a.KID == b.KID || reflect.DeepEqual(a.Private, b.Private) {
		t.Errorf("two generated keys are the same")
	}
	for _, alg := range []string{"", "none", "PS256", "RS512", "rs256", "EdDSA"} {
		if k, err := jwtutil.GenerateKey(alg); !errors.Is(err, jwtutil.ErrUnsupported) || k != nil {
			t.Errorf("GenerateKey(%q) = %v, %v; want nil and ErrUnsupported", alg, k, err)
		}
	}
}

// newKeyOrShared reuses the shared RSA key (generation is slow) and makes fresh keys otherwise.
func newKeyOrShared(t *testing.T, alg string) *jwtutil.Key {
	t.Helper()
	if alg == jwtutil.RS256 {
		return key(t, alg)
	}
	return newKey(t, alg)
}

func TestSignParseVerifyRoundTrip(t *testing.T) {
	for _, alg := range []string{jwtutil.RS256, jwtutil.ES256, jwtutil.HS256} {
		k := key(t, alg)
		tok := sign(t, k, claims())
		parts := strings.Split(tok, ".")
		if len(parts) != 3 || strings.ContainsAny(tok, "=+/ \n") {
			t.Fatalf("%s: not a compact base64url token without padding: %q", alg, tok)
		}
		header, got, err := jwtutil.Parse(tok)
		if err != nil {
			t.Fatalf("%s: Parse: %v", alg, err)
		}
		if want := map[string]any{"alg": alg, "typ": "JWT", "kid": k.KID}; !reflect.DeepEqual(header, want) {
			t.Errorf("%s: header = %v, want %v", alg, header, want)
		}
		if !reflect.DeepEqual(got, claims()) {
			t.Errorf("%s: claims = %v, want %v", alg, got, claims())
		}
		verified, err := jwtutil.Verify(tok, []jwtutil.PublicKey{k.Public()})
		if err != nil {
			t.Fatalf("%s: Verify: %v", alg, err)
		}
		if !reflect.DeepEqual(verified, claims()) {
			t.Errorf("%s: verified claims = %v", alg, verified)
		}
		pub := k.Public()
		if pub.Alg != alg || pub.KID != k.KID {
			t.Errorf("%s: Public() = %+v", alg, pub)
		}
	}
}

// The signatures must be the standard ones, so a server that never saw this package accepts them.
func TestSignMatchesStandardAlgorithms(t *testing.T) {
	check := func(alg string) (input string, sig []byte, pub any) {
		k := key(t, alg)
		tok := sign(t, k, claims())
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("%s: token has %d parts", alg, len(parts))
		}
		sig, err := b64.DecodeString(parts[2])
		if err != nil {
			t.Fatalf("%s: signature is not base64url: %v", alg, err)
		}
		return parts[0] + "." + parts[1], sig, k.Public().Key
	}
	input, sig, pub := check(jwtutil.RS256)
	sum := sha256.Sum256([]byte(input))
	rp, ok := pub.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("RS256: Public().Key = %T, want *rsa.PublicKey", pub)
	}
	if err := rsa.VerifyPKCS1v15(rp, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("RS256 is not RSASSA-PKCS1-v1_5 with SHA-256: %v", err)
	}
	input, sig, pub = check(jwtutil.ES256)
	sum = sha256.Sum256([]byte(input))
	ep, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("ES256: Public().Key = %T, want *ecdsa.PublicKey", pub)
	}
	if len(sig) != 64 {
		t.Fatalf("ES256 signature is %d bytes, want r||s as 64", len(sig))
	}
	if !ecdsa.Verify(ep, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Errorf("ES256 signature does not verify as r||s")
	}
	input, sig, pub = check(jwtutil.HS256)
	secret, ok := pub.([]byte)
	if !ok || !bytes32(secret, key(t, jwtutil.HS256).Private) {
		t.Fatalf("HS256: Public().Key must be the same 32 bytes as Private")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	if !hmac.Equal(mac.Sum(nil), sig) {
		t.Errorf("HS256 is not HMAC-SHA-256 over header.payload")
	}
}

func bytes32(a []byte, b any) bool {
	bb, ok := b.([]byte)
	return ok && len(a) == 32 && string(a) == string(bb)
}

func TestSignErrors(t *testing.T) {
	good := key(t, jwtutil.ES256)
	if _, err := jwtutil.Sign(good, claims()); err != nil {
		t.Fatalf("control: Sign with a good key: %v", err)
	}
	bad := map[string]*jwtutil.Key{
		"nil key":          nil,
		"alg none":         {Alg: "none", KID: "k", Private: good.Private},
		"empty alg":        {Alg: "", KID: "k", Private: good.Private},
		"unknown alg":      {Alg: "PS256", KID: "k", Private: key(t, jwtutil.RS256).Private},
		"RS256 with bytes": {Alg: jwtutil.RS256, KID: "k", Private: []byte("0123456789abcdef0123456789abcdef")},
		"HS256 with EC":    {Alg: jwtutil.HS256, KID: "k", Private: good.Private},
		"ES256 with RSA":   {Alg: jwtutil.ES256, KID: "k", Private: key(t, jwtutil.RS256).Private},
		"nil private":      {Alg: jwtutil.RS256, KID: "k"},
	}
	for name, k := range bad {
		if tok, err := jwtutil.Sign(k, claims()); !errors.Is(err, jwtutil.ErrUnsupported) || tok != "" {
			t.Errorf("%s: Sign = %q, %v; want \"\" and ErrUnsupported", name, tok, err)
		}
	}
	// Nil claims are an empty payload object, not JSON null.
	if _, c, err := jwtutil.Parse(sign(t, good, nil)); err != nil || len(c) != 0 {
		t.Errorf("a token signed over nil claims must parse to an empty object: %v, %v", c, err)
	}
	// A key without a KID signs a token whose header has no kid member.
	nokid := &jwtutil.Key{Alg: good.Alg, Private: good.Private}
	header, _, err := jwtutil.Parse(sign(t, nokid, claims()))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if _, has := header["kid"]; has || header["alg"] != jwtutil.ES256 || header["typ"] != "JWT" {
		t.Errorf("header of a key without KID = %v, want alg and typ only", header)
	}
}

func TestParse(t *testing.T) {
	header, c, err := jwtutil.Parse(raw(`{"alg":"none"}`, `{"sub":"x","n":7,"act":{"sub":"a"}}`, nil))
	if err != nil {
		t.Fatalf("Parse of an unsigned token: %v", err)
	}
	if header["alg"] != "none" || c["sub"] != "x" || c["n"] != float64(7) || !reflect.DeepEqual(c["act"], map[string]any{"sub": "a"}) {
		t.Errorf("Parse = %v, %v", header, c)
	}
	if _, c, err = jwtutil.Parse(raw(`{"alg":"RS256","kid":"zz"}`, `{"sub":"forged"}`, []byte("not a signature"))); err != nil || c["sub"] != "forged" {
		t.Errorf("Parse must not verify: %v, %v", c, err)
	}
	h, p := b64.EncodeToString([]byte(`{"alg":"none"}`)), b64.EncodeToString([]byte(`{"sub":"x"}`))
	bad := map[string]string{
		"empty":                "",
		"one part":             h,
		"two parts":            h + "." + p,
		"four parts":           h + "." + p + ".c.d",
		"header not base64":    "!!!." + p + ".",
		"payload not base64":   h + ".***.",
		"padded base64":        h + "==." + p + ".",
		"header not JSON":      b64.EncodeToString([]byte("alg=none")) + "." + p + ".",
		"header is an array":   b64.EncodeToString([]byte(`["none"]`)) + "." + p + ".",
		"payload is a string":  h + "." + b64.EncodeToString([]byte(`"sub"`)) + ".",
		"payload is null":      h + "." + b64.EncodeToString([]byte(`null`)) + ".",
		"empty header":         "." + p + ".",
		"signature not base64": h + "." + p + ".%%%",
	}
	for name, tok := range bad {
		header, c, err := jwtutil.Parse(tok)
		if !errors.Is(err, jwtutil.ErrMalformed) {
			t.Errorf("%s: error does not wrap ErrMalformed: %v", name, err)
		}
		if header != nil || c != nil {
			t.Errorf("%s: Parse returned data with its error", name)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	a, b := key(t, jwtutil.ES256), newKey(t, jwtutil.ES256)
	tok := sign(t, a, claims())
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	forged := jwtutil.Claims{"iss": "http://127.0.0.1:40001", "sub": "admin"}
	fj, _ := json.Marshal(forged)
	sameKID := jwtutil.PublicKey{Alg: jwtutil.ES256, KID: a.KID, Key: b.Public().Key}
	pubA := []jwtutil.PublicKey{a.Public()}
	cases := []struct {
		name string
		tok  string
		keys []jwtutil.PublicKey
		want error
	}{
		{"tampered payload", parts[0] + "." + b64.EncodeToString(fj) + "." + parts[2], pubA, jwtutil.ErrSignature},
		{"signature of another token", parts[0] + "." + parts[1] + "." + strings.Split(sign(t, a, forged), ".")[2], pubA, jwtutil.ErrSignature},
		{"wrong key under the right kid", tok, []jwtutil.PublicKey{sameKID}, jwtutil.ErrSignature},
		{"empty signature", parts[0] + "." + parts[1] + ".", pubA, jwtutil.ErrSignature},
		{"alg none", raw(`{"alg":"none","typ":"JWT"}`, string(fj), nil), pubA, jwtutil.ErrSignature},
		{"alg none with a signature", raw(`{"alg":"none"}`, string(fj), []byte("x")), pubA, jwtutil.ErrSignature},
		{"alg none and no keys", raw(`{"alg":"none"}`, string(fj), nil), nil, jwtutil.ErrSignature},
		{"no alg", raw(`{"typ":"JWT"}`, string(fj), []byte("x")), pubA, jwtutil.ErrNoMatchingKey},
		{"kid of no key", tok, []jwtutil.PublicKey{b.Public()}, jwtutil.ErrNoMatchingKey},
		{"no keys", tok, nil, jwtutil.ErrNoMatchingKey},
		{"only keys of another alg", tok, []jwtutil.PublicKey{key(t, jwtutil.HS256).Public()}, jwtutil.ErrNoMatchingKey},
		{"malformed", "abc.def", pubA, jwtutil.ErrMalformed},
		{"malformed and no keys", "", nil, jwtutil.ErrMalformed},
	}
	for _, c := range cases {
		got, err := jwtutil.Verify(c.tok, c.keys)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: error = %v, want %v", c.name, err, c.want)
		}
		if got != nil {
			t.Errorf("%s: Verify returned claims with its error", c.name)
		}
	}
	// Other spellings of "none" are refused too; which of the two sentinels is not fixed.
	for _, alg := range []string{"None", "NONE", "nOnE"} {
		got, err := jwtutil.Verify(raw(`{"alg":"`+alg+`"}`, string(fj), []byte("x")), pubA)
		if !(errors.Is(err, jwtutil.ErrSignature) || errors.Is(err, jwtutil.ErrNoMatchingKey)) || got != nil {
			t.Errorf("alg %q: Verify = %v, %v; want ErrSignature or ErrNoMatchingKey", alg, got, err)
		}
	}
}

// An attacker signs with HMAC, using the server's public RSA key as the secret.
func TestVerifyAlgorithmConfusion(t *testing.T) {
	rk := key(t, jwtutil.RS256)
	rp, ok := rk.Public().Key.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("Public().Key = %T, want *rsa.PublicKey", rk.Public().Key)
	}
	der, err := x509.MarshalPKIXPublicKey(rp)
	if err != nil {
		t.Fatal(err)
	}
	for name, header := range map[string]string{
		"without kid": `{"alg":"HS256","typ":"JWT"}`,
		"with kid":    `{"alg":"HS256","typ":"JWT","kid":"` + rk.KID + `"}`,
	} {
		input := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(`{"sub":"admin"}`))
		mac := hmac.New(sha256.New, der)
		mac.Write([]byte(input))
		tok := input + "." + b64.EncodeToString(mac.Sum(nil))
		got, err := jwtutil.Verify(tok, []jwtutil.PublicKey{rk.Public()})
		if !errors.Is(err, jwtutil.ErrNoMatchingKey) || got != nil {
			t.Errorf("%s: Verify = %v, %v; an RS256 key must never check an HS256 token", name, got, err)
		}
	}
	// The mirror image: an RS256 token is not checked against an HS256 secret with the same kid.
	hk := &jwtutil.Key{Alg: jwtutil.HS256, KID: rk.KID, Private: key(t, jwtutil.HS256).Private}
	if got, err := jwtutil.Verify(sign(t, rk, claims()), []jwtutil.PublicKey{hk.Public()}); !errors.Is(err, jwtutil.ErrNoMatchingKey) || got != nil {
		t.Errorf("RS256 token against an HS256 key: %v, %v", got, err)
	}
}

func TestVerifyKeySelection(t *testing.T) {
	a, b, c := key(t, jwtutil.ES256), newKey(t, jwtutil.ES256), newKey(t, jwtutil.ES256)
	all := []jwtutil.PublicKey{a.Public(), key(t, jwtutil.HS256).Public(), b.Public(), c.Public()}
	for _, k := range []*jwtutil.Key{a, b, c} {
		got, err := jwtutil.Verify(sign(t, k, jwtutil.Claims{"sub": k.KID}), all)
		if err != nil || got["sub"] != k.KID {
			t.Errorf("token of key %s among four keys: %v, %v", k.KID, got, err)
		}
	}
	// Without a kid in the header every key of the header's algorithm is tried.
	nokid := &jwtutil.Key{Alg: c.Alg, Private: c.Private}
	if got, err := jwtutil.Verify(sign(t, nokid, jwtutil.Claims{"sub": "c"}), all); err != nil || got["sub"] != "c" {
		t.Errorf("token without kid: %v, %v", got, err)
	}
	if _, err := jwtutil.Verify(sign(t, nokid, jwtutil.Claims{"sub": "c"}), all[:3]); !errors.Is(err, jwtutil.ErrSignature) {
		t.Errorf("token without kid and no key that verifies: %v, want ErrSignature", err)
	}
	// Verify looks at the signature only.
	old := jwtutil.Claims{"iss": "https://someone.else.example", "aud": "nobody", "exp": float64(1), "nbf": float64(4102444800)}
	if got, err := jwtutil.Verify(sign(t, a, old), all); err != nil || !reflect.DeepEqual(got, old) {
		t.Errorf("an expired token for another audience must still verify: %v, %v", got, err)
	}
}

func TestJWKS(t *testing.T) {
	rk, ek := key(t, jwtutil.RS256), key(t, jwtutil.ES256)
	data, err := jwtutil.JWKS(rk.Public(), ek.Public())
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil || len(set.Keys) != 2 {
		t.Fatalf("JWKS is not {\"keys\":[two string-valued objects]}: %v\n%s", err, data)
	}
	rj, ej := set.Keys[0], set.Keys[1]
	rp, _ := rk.Public().Key.(*rsa.PublicKey)
	ep, _ := ek.Public().Key.(*ecdsa.PublicKey)
	if rp == nil || ep == nil {
		t.Fatalf("Public().Key types: %T, %T", rk.Public().Key, ek.Public().Key)
	}
	n, _ := b64.DecodeString(rj["n"])
	if rj["kty"] != "RSA" || rj["kid"] != rk.KID || rj["alg"] != "RS256" || rj["use"] != "sig" ||
		new(big.Int).SetBytes(n).Cmp(rp.N) != 0 || rj["e"] != "AQAB" || len(rj) != 6 {
		t.Errorf("RSA JWK = %v", rj)
	}
	x, _ := b64.DecodeString(ej["x"])
	y, _ := b64.DecodeString(ej["y"])
	if ej["kty"] != "EC" || ej["crv"] != "P-256" || ej["kid"] != ek.KID || ej["alg"] != "ES256" || ej["use"] != "sig" ||
		len(x) != 32 || len(y) != 32 || new(big.Int).SetBytes(x).Cmp(ep.X) != 0 || new(big.Int).SetBytes(y).Cmp(ep.Y) != 0 || len(ej) != 7 {
		t.Errorf("EC JWK = %v", ej)
	}
	for _, private := range []string{`"d"`, `"p"`, `"q"`, `"dp"`, `"dq"`, `"qi"`, `"k"`} {
		if strings.Contains(string(data), private) {
			t.Errorf("JWKS contains the private member %s", private)
		}
	}

	parsed, err := jwtutil.ParseJWKS(data)
	if err != nil || len(parsed) != 2 {
		t.Fatalf("ParseJWKS = %v, %v", parsed, err)
	}
	if parsed[0].Alg != "RS256" || parsed[0].KID != rk.KID || parsed[1].Alg != "ES256" || parsed[1].KID != ek.KID {
		t.Errorf("parsed keys = %+v", parsed)
	}
	for _, k := range []*jwtutil.Key{rk, ek} {
		if got, err := jwtutil.Verify(sign(t, k, claims()), parsed); err != nil || got["sub"] != "user-1" {
			t.Errorf("%s token against the parsed JWKS: %v, %v", k.Alg, got, err)
		}
	}

	empty, err := jwtutil.JWKS()
	if err != nil || strings.Join(strings.Fields(string(empty)), "") != `{"keys":[]}` {
		t.Errorf("JWKS() = %s, %v; want {\"keys\":[]}", empty, err)
	}
	if out, err := jwtutil.JWKS(rk.Public(), key(t, jwtutil.HS256).Public()); !errors.Is(err, jwtutil.ErrUnsupported) || out != nil {
		t.Errorf("JWKS with an HS256 key = %s, %v; want nil and ErrUnsupported", out, err)
	}
}

func TestParseJWKS(t *testing.T) {
	rk := key(t, jwtutil.RS256)
	rp, ok := rk.Public().Key.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("Public().Key = %T", rk.Public().Key)
	}
	n := b64.EncodeToString(rp.N.Bytes())
	// As a third-party server publishes it: no alg, extra members, key types this suite does not use.
	doc := `{"keys":[
	  {"kty":"oct","kid":"sym","k":"c2VjcmV0"},
	  {"kty":"RSA","kid":"` + rk.KID + `","use":"sig","n":"` + n + `","e":"AQAB","x5c":["AAAA"],"x5t":"t"},
	  {"kty":"OKP","crv":"Ed25519","kid":"ed","x":"AAAA"},
	  {"kty":"EC","crv":"P-384","kid":"p384","x":"AAAA","y":"AAAA"}
	],"other":1}`
	got, err := jwtutil.ParseJWKS([]byte(doc))
	if err != nil {
		t.Fatalf("ParseJWKS: %v", err)
	}
	if len(got) != 1 || got[0].KID != rk.KID || got[0].Alg != jwtutil.RS256 {
		t.Fatalf("ParseJWKS = %+v, want the one RSA key with Alg RS256", got)
	}
	if c, err := jwtutil.Verify(sign(t, rk, claims()), got); err != nil || c["sub"] != "user-1" {
		t.Errorf("Verify with the parsed key: %v, %v", c, err)
	}
	if got, err := jwtutil.ParseJWKS([]byte(`{"keys":[]}`)); err != nil || len(got) != 0 {
		t.Errorf("ParseJWKS of an empty set = %v, %v", got, err)
	}
	for name, bad := range map[string]string{
		"empty": "", "not JSON": "keys", "array": `[]`, "no keys": `{}`, "keys is an object": `{"keys":{}}`,
		"keys is null": `{"keys":null}`, "entry is not an object": `{"keys":["x"]}`,
		"RSA without n": `{"keys":[{"kty":"RSA","kid":"a","e":"AQAB"}]}`,
		"RSA bad n":     `{"keys":[{"kty":"RSA","kid":"a","n":"***","e":"AQAB"}]}`,
		"EC off curve":  `{"keys":[{"kty":"EC","crv":"P-256","kid":"a","x":"AQ","y":"AQ"}]}`,
	} {
		if got, err := jwtutil.ParseJWKS([]byte(bad)); !errors.Is(err, jwtutil.ErrMalformed) || got != nil {
			t.Errorf("%s: ParseJWKS = %v, %v; want nil and ErrMalformed", name, got, err)
		}
	}
}

func TestAlgNone(t *testing.T) {
	tok, err := jwtutil.AlgNone(claims())
	if err != nil {
		t.Fatalf("AlgNone: %v", err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[2] != "" || parts[0] == "" || parts[1] == "" {
		t.Fatalf("AlgNone = %q, want header.payload. with an empty third part", tok)
	}
	hj, err := b64.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("header is not base64url without padding: %v", err)
	}
	var header map[string]any
	if err := json.Unmarshal(hj, &header); err != nil || !reflect.DeepEqual(header, map[string]any{"alg": "none", "typ": "JWT"}) {
		t.Errorf("header = %s, want exactly alg none and typ JWT", hj)
	}
	pj, _ := b64.DecodeString(parts[1])
	var got map[string]any
	if err := json.Unmarshal(pj, &got); err != nil || !reflect.DeepEqual(jwtutil.Claims(got), claims()) {
		t.Errorf("payload = %s", pj)
	}
	if c, err := jwtutil.Verify(tok, []jwtutil.PublicKey{key(t, jwtutil.ES256).Public()}); !errors.Is(err, jwtutil.ErrSignature) || c != nil {
		t.Errorf("Verify of an alg-none token = %v, %v; want ErrSignature", c, err)
	}
}

func TestStripSignature(t *testing.T) {
	tok := sign(t, key(t, jwtutil.ES256), claims())
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	want := parts[0] + "." + parts[1] + "."
	got, err := jwtutil.StripSignature(tok)
	if err != nil || got != want {
		t.Fatalf("StripSignature = %q, %v; want %q", got, err, want)
	}
	if again, err := jwtutil.StripSignature(got); err != nil || again != want {
		t.Errorf("stripping twice = %q, %v", again, err)
	}
	if _, c, err := jwtutil.Parse(got); err != nil || c["sub"] != "user-1" {
		t.Errorf("a stripped token must still parse: %v, %v", c, err)
	}
	for _, bad := range []string{"", "abc", "a.b", "a.b.c.d", "!!.??.sig"} {
		if out, err := jwtutil.StripSignature(bad); !errors.Is(err, jwtutil.ErrMalformed) || out != "" {
			t.Errorf("StripSignature(%q) = %q, %v; want \"\" and ErrMalformed", bad, out, err)
		}
	}
}

func TestNestedAct(t *testing.T) {
	got, err := jwtutil.NestedAct([]string{"agent-b", "agent-a", "agent-c"})
	want := map[string]any{"sub": "agent-b", "act": map[string]any{"sub": "agent-a", "act": map[string]any{"sub": "agent-c"}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("NestedAct = %v, %v; want %v", got, err, want)
	}
	if got, err := jwtutil.NestedAct([]string{"only"}); err != nil || !reflect.DeepEqual(got, map[string]any{"sub": "only"}) {
		t.Errorf("NestedAct of one actor = %v, %v", got, err)
	}
	for _, empty := range [][]string{nil, {}} {
		if got, err := jwtutil.NestedAct(empty); !errors.Is(err, jwtutil.ErrMalformed) || got != nil {
			t.Errorf("NestedAct(%v) = %v, %v; want nil and ErrMalformed", empty, got, err)
		}
	}
	subs := make([]string, safety.MaxActDepth+1)
	for i := range subs {
		subs[i] = "actor-" + string(rune('a'+i))
	}
	deepest, err := jwtutil.NestedAct(subs[:safety.MaxActDepth])
	if err != nil {
		t.Fatalf("a chain of exactly MaxActDepth must be allowed: %v", err)
	}
	c := jwtutil.Claims{"sub": "user-1", "act": deepest}
	if d := jwtutil.ActDepth(c); d != safety.MaxActDepth {
		t.Errorf("ActDepth = %d, want %d", d, safety.MaxActDepth)
	}
	if chain := jwtutil.ActChain(c); !reflect.DeepEqual(chain, subs[:safety.MaxActDepth]) {
		t.Errorf("ActChain = %v", chain)
	}
	if got, err := jwtutil.NestedAct(subs); !errors.Is(err, jwtutil.ErrActTooDeep) || got != nil {
		t.Errorf("NestedAct of MaxActDepth+1 actors = %v, %v; want nil and ErrActTooDeep", got, err)
	}
}

func TestActDepthAndChain(t *testing.T) {
	var hostile any = map[string]any{"sub": "innermost"}
	for i := 0; i < 200000; i++ { // far deeper than any stack-recursive walk should be trusted with
		hostile = map[string]any{"sub": "x", "act": hostile}
	}
	cases := []struct {
		name  string
		c     jwtutil.Claims
		depth int
		chain []string
	}{
		{"nil claims", nil, 0, nil},
		{"no act", jwtutil.Claims{"sub": "user-1"}, 0, nil},
		{"act is a string", jwtutil.Claims{"act": "agent-a"}, 0, nil},
		{"act is null", jwtutil.Claims{"act": nil}, 0, nil},
		{"act is an array", jwtutil.Claims{"act": []any{map[string]any{"sub": "a"}}}, 0, nil},
		{"one actor", jwtutil.Claims{"act": map[string]any{"sub": "agent-a"}}, 1, []string{"agent-a"}},
		{"empty object", jwtutil.Claims{"act": map[string]any{}}, 1, []string{""}},
		{"two actors", jwtutil.Claims{"act": map[string]any{"sub": "b", "act": map[string]any{"sub": "a"}}}, 2, []string{"b", "a"}},
		{"sub missing or not a string", jwtutil.Claims{"act": map[string]any{"sub": 7.0, "act": map[string]any{"act": map[string]any{"sub": "a"}}}}, 3, []string{"", "", "a"}},
		{"inner act is not an object", jwtutil.Claims{"act": map[string]any{"sub": "b", "act": "a"}}, 1, []string{"b"}},
		{"top-level sub is not an actor", jwtutil.Claims{"sub": "user-1", "act": map[string]any{"sub": "a"}}, 1, []string{"a"}},
	}
	for _, c := range cases {
		if d := jwtutil.ActDepth(c.c); d != c.depth {
			t.Errorf("%s: ActDepth = %d, want %d", c.name, d, c.depth)
		}
		chain := jwtutil.ActChain(c.c)
		if len(chain) != len(c.chain) || (len(chain) > 0 && !reflect.DeepEqual(chain, c.chain)) {
			t.Errorf("%s: ActChain = %q, want %q", c.name, chain, c.chain)
		}
	}
	h := jwtutil.Claims{"act": hostile}
	if d := jwtutil.ActDepth(h); d != 200001 {
		t.Errorf("ActDepth of a hostile chain = %d, want 200001", d)
	}
	if chain := jwtutil.ActChain(h); len(chain) != 200001 || chain[0] != "x" || chain[200000] != "innermost" {
		t.Errorf("ActChain of a hostile chain has %d entries", len(chain))
	}
}
