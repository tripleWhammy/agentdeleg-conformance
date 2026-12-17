package goodasmeta_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

func TestJWKS(t *testing.T) {
	w := newWorld(t)
	r := w.send(http.MethodGet, goodas.PathJWKS, "", nil)
	if r.status != http.StatusOK {
		t.Fatalf("GET %s: status %d (%s)", goodas.PathJWKS, r.status, r.raw)
	}
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	keys, err := jwtutil.ParseJWKS([]byte(r.raw))
	if err != nil || len(keys) != 1 {
		t.Fatalf("ParseJWKS: %d keys, %v; want exactly one", len(keys), err)
	}
	if keys[0].KID == "" {
		t.Errorf("the published key has no kid")
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(r.raw), &set); err != nil || len(set.Keys) != 1 {
		t.Fatalf("JWKS body is not {\"keys\":[one key]}: %v", err)
	}
	for _, private := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if _, ok := set.Keys[0][private]; ok {
			t.Errorf("the published JWK carries the private member %q", private)
		}
	}

	issued := []string{w.password("agent-a"), w.clientToken("agent-b")}
	issued = append(issued, w.token(w.exchange("agent-a", issued[0], w.clientToken("agent-a"), "audience", rsA), "exchange"))
	for i, tok := range issued {
		c, err := jwtutil.Verify(tok, keys)
		if err != nil {
			t.Errorf("token %d does not verify against the published key: %v", i, err)
			continue
		}
		if c["iss"] != w.issuer {
			t.Errorf("token %d: iss = %v, want %s", i, c["iss"], w.issuer)
		}
		h, _, _ := jwtutil.Parse(tok)
		if h["kid"] != keys[0].KID {
			t.Errorf("token %d: header kid %v, want the published kid %q", i, h["kid"], keys[0].KID)
		}
	}
	if _, err := jwtutil.Verify(forge(t, jwtutil.Claims{"iss": w.issuer, "sub": "user-1"}), keys); err == nil {
		t.Errorf("a token signed by another key verifies against the published key")
	}

	// A second server has its own key.
	other := newWorld(t)
	if _, err := jwtutil.Verify(other.password("agent-a"), keys); err == nil {
		t.Errorf("two servers share a signing key: New must generate a fresh one")
	}
	if r := w.post(goodas.PathJWKS, ""); r.status != http.StatusMethodNotAllowed {
		t.Errorf("POST %s: status %d, want 405", goodas.PathJWKS, r.status)
	}
}

func TestMetadata(t *testing.T) {
	w := newWorld(t)
	r := w.send(http.MethodGet, goodas.PathMetadata, "", nil)
	if r.status != http.StatusOK {
		t.Fatalf("GET %s: status %d (%s)", goodas.PathMetadata, r.status, r.raw)
	}
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	for k, want := range map[string]string{
		"issuer":                 w.issuer,
		"token_endpoint":         w.issuer + goodas.PathToken,
		"jwks_uri":               w.issuer + goodas.PathJWKS,
		"introspection_endpoint": w.issuer + goodas.PathIntrospect,
		"revocation_endpoint":    w.issuer + goodas.PathRevoke,
	} {
		if r.body[k] != want {
			t.Errorf("%s = %v, want %s", k, r.body[k], want)
		}
	}
	lists := map[string][]string{
		"grant_types_supported":                 {"client_credentials", "password", grantExchange},
		"token_endpoint_auth_methods_supported": {"client_secret_basic", "client_secret_post"},
	}
	for k, want := range lists {
		var got []string
		raw, _ := r.body[k].([]any)
		for _, x := range raw {
			s, _ := x.(string)
			got = append(got, s)
		}
		sort.Strings(got)
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v, want %v in any order", k, r.body[k], want)
		}
	}
	if r := w.post(goodas.PathMetadata, ""); r.status != http.StatusMethodNotAllowed {
		t.Errorf("POST %s: status %d, want 405", goodas.PathMetadata, r.status)
	}
}

func TestIntrospectActive(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a")
	delegated := w.token(w.exchange("agent-a", subject, w.clientToken("agent-a"), "audience", rsA, "scope", "read"), "delegated exchange")
	c := claims(t, delegated)

	r := w.introspect("agent-a", delegated)
	wantActive(t, "delegated token", r)
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	for k, want := range map[string]any{
		"iss": w.issuer, "sub": "user-1", "aud": rsA, "client_id": "agent-a",
		"jti": c["jti"], "token_type": "Bearer", "scope": "read",
	} {
		if r.body[k] != want {
			t.Errorf("%s = %v, want %v", k, r.body[k], want)
		}
	}
	if num(r.body["exp"]) != num(c["exp"]) || num(r.body["iat"]) != num(c["iat"]) || num(r.body["exp"]) <= 0 {
		t.Errorf("exp, iat = %v, %v; want the token's %v, %v", r.body["exp"], r.body["iat"], c["exp"], c["iat"])
	}
	act, _ := r.body["act"].(map[string]any)
	if len(act) != 1 || act["sub"] != "agent-a" {
		t.Errorf("act = %v, want the token's {\"sub\":\"agent-a\"}", r.body["act"])
	}
	if _, ok := r.body["may_act"]; ok {
		t.Errorf("introspection of an exchanged token shows may_act")
	}

	// Any authenticated client may introspect any token.
	wantActive(t, "delegated token, asked by agent-b", w.introspect("agent-b", delegated))

	// Two hops: the nested act comes back unchanged.
	t1 := w.token(w.exchange("agent-a", subject, w.clientToken("agent-a"), "audience", "agent-b"), "hop 1")
	t2 := w.token(w.exchange("agent-b", t1, w.clientToken("agent-b"), "audience", rsB), "hop 2")
	r = w.introspect("agent-b", t2)
	wantActive(t, "two-hop token", r)
	if want := (map[string]any{"sub": "agent-b", "act": map[string]any{"sub": "agent-a"}}); !reflect.DeepEqual(r.body["act"], want) {
		t.Errorf("act = %v, want %v", r.body["act"], want)
	}

	// A token without scope and act: neither member is present.
	r = w.introspect("agent-a", w.clientToken("agent-b"))
	wantActive(t, "client credentials token", r)
	if r.body["sub"] != "agent-b" || r.body["client_id"] != "agent-b" || r.body["aud"] != w.issuer {
		t.Errorf("sub %v client_id %v aud %v, want agent-b agent-b %s", r.body["sub"], r.body["client_id"], r.body["aud"], w.issuer)
	}
	for _, k := range []string{"scope", "act"} {
		if _, ok := r.body[k]; ok {
			t.Errorf("introspection shows %s although the token has none", k)
		}
	}

	// Several audiences come back as an array.
	both := w.token(w.exchange("agent-a", subject, "", "audience", rsA, "audience", rsB), "exchange for two audiences")
	r = w.introspect("agent-a", both)
	if want := []any{rsA, rsB}; !reflect.DeepEqual(r.body["aud"], want) {
		t.Errorf("aud = %v, want %v", r.body["aud"], want)
	}
}

func TestIntrospectInactive(t *testing.T) {
	w := newWorld(t)
	good := w.password("agent-a")
	wantActive(t, "fresh token", w.introspect("agent-a", good))

	wantInactive(t, "garbage", w.introspect("agent-a", "not-a-jwt"))
	wantInactive(t, "three empty parts", w.introspect("agent-a", ".."))
	c := claims(t, good)
	wantInactive(t, "the same claims signed by another key", w.introspect("agent-a", forge(t, c)))
	if stripped, err := jwtutil.StripSignature(good); err != nil {
		t.Errorf("jwtutil.StripSignature: %v", err)
	} else {
		wantInactive(t, "signature stripped", w.introspect("agent-a", stripped))
	}
	if none, err := jwtutil.AlgNone(c); err != nil {
		t.Errorf("jwtutil.AlgNone: %v", err)
	} else {
		wantInactive(t, "alg none", w.introspect("agent-a", none))
	}

	short := w.password("adc-short")
	wantActive(t, "short-lived token before exp", w.introspect("agent-a", short))
	w.clock.Add(time.Second)
	wantInactive(t, "short-lived token at exp", w.introspect("agent-a", short))
	wantActive(t, "long-lived token one second later", w.introspect("agent-a", good))
	w.clock.Add(goodas.DefaultTTL)
	wantInactive(t, "long-lived token after exp", w.introspect("agent-a", good))
}

func TestIntrospectRequestErrors(t *testing.T) {
	w := newWorld(t)
	tok := w.password("agent-a")
	wantActive(t, "control", w.introspect("agent-a", tok))

	wantError(t, "no client credentials", w.introspect("", tok), http.StatusUnauthorized, "invalid_client")
	wantError(t, "unknown client", w.introspect("nobody", tok), http.StatusUnauthorized, "invalid_client")
	wantError(t, "no token parameter", w.post(goodas.PathIntrospect, "agent-a"), http.StatusBadRequest, "invalid_request")
	wantError(t, "empty token parameter", w.post(goodas.PathIntrospect, "agent-a", "token", ""), http.StatusBadRequest, "invalid_request")
	wantError(t, "body over 32 KiB", w.post(goodas.PathIntrospect, "agent-a", "token", tok, "pad", strings.Repeat("a", 40_000)),
		http.StatusRequestEntityTooLarge, "invalid_request")
	if r := w.send(http.MethodGet, goodas.PathIntrospect+"?token="+url.QueryEscape(tok), "agent-a", nil); r.status != http.StatusMethodNotAllowed {
		t.Errorf("GET %s: status %d, want 405", goodas.PathIntrospect, r.status)
	}
	// client_secret_post works here as at the token endpoint.
	r := w.post(goodas.PathIntrospect, "", "token", tok, "client_id", "agent-b", "client_secret", secrets["agent-b"])
	wantActive(t, "client_id and client_secret in the form", r)
}

func TestRevoke(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a")
	other := w.password("agent-a")
	if r := w.exchange("agent-a", subject, ""); r.status != http.StatusOK {
		t.Fatalf("control exchange: status %d (%s)", r.status, r.raw)
	}

	wantError(t, "no client credentials", w.revoke("", subject), http.StatusUnauthorized, "invalid_client")
	wantError(t, "no token parameter", w.post(goodas.PathRevoke, "agent-a"), http.StatusBadRequest, "invalid_request")
	wantError(t, "body over 32 KiB", w.post(goodas.PathRevoke, "agent-a", "token", subject, "pad", strings.Repeat("a", 40_000)),
		http.StatusRequestEntityTooLarge, "invalid_request")
	if r := w.send(http.MethodGet, goodas.PathRevoke, "agent-a", nil); r.status != http.StatusMethodNotAllowed {
		t.Errorf("GET %s: status %d, want 405", goodas.PathRevoke, r.status)
	}
	wantActive(t, "token after the refused revocations", w.introspect("agent-a", subject))

	// Another client's revocation answers 200 and changes nothing.
	if r := w.revoke("agent-b", subject); r.status != http.StatusOK {
		t.Errorf("revocation by another client: status %d, want 200", r.status)
	}
	wantActive(t, "token after another client's revocation", w.introspect("agent-a", subject))
	if r := w.exchange("agent-a", subject, ""); r.status != http.StatusOK {
		t.Errorf("exchange after another client's revocation: status %d, want 200", r.status)
	}

	// Things that are not a token of this server: 200, nothing happens.
	for name, tok := range map[string]string{"garbage": "not-a-jwt", "forged": forge(t, claims(t, subject))} {
		if r := w.revoke("agent-a", tok); r.status != http.StatusOK {
			t.Errorf("revocation of %s: status %d, want 200", name, r.status)
		}
	}
	wantActive(t, "token after a forged copy was revoked", w.introspect("agent-a", subject))

	// The owner's revocation takes effect at once, and twice is fine.
	for i := 0; i < 2; i++ {
		r := w.revoke("agent-a", subject)
		if r.status != http.StatusOK {
			t.Errorf("revocation %d by the owner: status %d (%s), want 200", i+1, r.status, r.raw)
		}
		if cc := r.header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("revocation response Cache-Control = %q, want no-store", cc)
		}
	}
	wantInactive(t, "revoked token", w.introspect("agent-a", subject))
	wantError(t, "revoked subject token", w.exchange("agent-a", subject, ""), http.StatusBadRequest, "invalid_request")
	wantError(t, "revoked subject token with an actor", w.exchange("agent-a", subject, w.clientToken("agent-a")), http.StatusBadRequest, "invalid_request")

	// Only that one token is revoked.
	wantActive(t, "the user's other token", w.introspect("agent-a", other))
	if r := w.exchange("agent-a", other, ""); r.status != http.StatusOK {
		t.Errorf("exchange of the user's other token: status %d, want 200", r.status)
	}
	// A token issued from it before the revocation stays valid: revocation is per token.
	fresh := w.password("agent-a")
	derived := w.token(w.exchange("agent-a", fresh, ""), "exchange before revocation")
	if r := w.revoke("agent-a", fresh); r.status != http.StatusOK {
		t.Errorf("revocation: status %d", r.status)
	}
	wantActive(t, "token derived before the revocation", w.introspect("agent-a", derived))
}

func TestRevokedActorToken(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a")
	actor := w.clientToken("agent-a")
	if r := w.exchange("agent-a", subject, actor); r.status != http.StatusOK {
		t.Fatalf("control exchange: status %d (%s)", r.status, r.raw)
	}
	if r := w.revoke("agent-a", actor); r.status != http.StatusOK {
		t.Fatalf("revocation: status %d (%s)", r.status, r.raw)
	}
	wantError(t, "revoked actor token", w.exchange("agent-a", subject, actor), http.StatusBadRequest, "invalid_request")
	if r := w.exchange("agent-a", subject, ""); r.status != http.StatusOK {
		t.Errorf("the same exchange without the revoked actor token: status %d, want 200", r.status)
	}
	if r := w.exchange("agent-a", subject, w.clientToken("agent-a")); r.status != http.StatusOK {
		t.Errorf("the same exchange with a new actor token: status %d, want 200", r.status)
	}
}

func TestMutationIgnoreRevocation(t *testing.T) {
	w := newWorld(t, goodas.MutIgnoreRevocation)
	subject := w.password("agent-a")
	actor := w.clientToken("agent-a")
	for _, tok := range []string{subject, actor} {
		if r := w.revoke("agent-a", tok); r.status != http.StatusOK {
			t.Fatalf("revocation: status %d (%s)", r.status, r.raw)
		}
	}
	r := w.exchange("agent-a", subject, actor)
	if c := claims(t, w.token(r, "exchange with a revoked subject and actor token")); c["sub"] != "user-1" {
		t.Errorf("sub = %v, want user-1", c["sub"])
	}
	// Only the token endpoint's check is switched off.
	wantInactive(t, "revoked subject token", w.introspect("agent-a", subject))
	wantInactive(t, "revoked actor token", w.introspect("agent-a", actor))
	wantError(t, "forged subject token", w.exchange("agent-a", forge(t, claims(t, subject)), ""), http.StatusBadRequest, "invalid_request")
	short := w.password("adc-short")
	w.clock.Add(2 * time.Second)
	wantError(t, "expired subject token", w.exchange("adc-short", short, ""), http.StatusBadRequest, "invalid_request")
}

func TestConcurrentRevokeAndExchange(t *testing.T) {
	w := newWorld(t)
	keep := w.password("agent-a")
	const n = 16
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := w.post(goodas.PathToken, "agent-a", "grant_type", "password", "username", "user-1", "password", "pw-1")
			tok, _ := r.body["access_token"].(string)
			if r.status != http.StatusOK || tok == "" {
				t.Errorf("goroutine %d: password grant status %d", i, r.status)
				return
			}
			if r := w.revoke("agent-a", tok); r.status != http.StatusOK {
				t.Errorf("goroutine %d: revocation status %d", i, r.status)
			}
			if r := w.exchange("agent-a", tok, ""); r.status != http.StatusBadRequest || r.body["error"] != "invalid_request" {
				t.Errorf("goroutine %d: exchange of the revoked token: status %d (%s), want 400 invalid_request", i, r.status, r.raw)
			}
			if r := w.introspect("agent-b", tok); r.body["active"] != false {
				t.Errorf("goroutine %d: revoked token introspects as %s", i, r.raw)
			}
			if r := w.exchange("agent-a", keep, ""); r.status != http.StatusOK {
				t.Errorf("goroutine %d: exchange of an untouched token: status %d", i, r.status)
			}
			if r := w.introspect("agent-a", keep); r.body["active"] != true {
				t.Errorf("goroutine %d: untouched token introspects as %s", i, r.raw)
			}
		}(i)
	}
	wg.Wait()
}
