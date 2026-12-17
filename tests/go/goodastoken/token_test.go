package goodastoken_test

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

func TestMutationsList(t *testing.T) {
	want := []string{
		goodas.MutAcceptExpiredActor, goodas.MutAcceptExpiredSubject, goodas.MutAcceptMissingSubjectType,
		goodas.MutAllowScopeWidening, goodas.MutIgnoreActorTokenType, goodas.MutIgnoreMayAct,
		goodas.MutIgnoreRevocation, goodas.MutInvalidGrantOnMissingSubj, goodas.MutIssueForUnknownTarget,
		goodas.MutNoIssuedTokenType, goodas.MutNoScopeInResponse, goodas.MutTrustAnyIssuer,
	}
	sort.Strings(want)
	got := goodas.Mutations()
	if !equalStrings(got, want) {
		t.Fatalf("Mutations() = %v, want %v", got, want)
	}
	got[0] = "changed"
	if goodas.Mutations()[0] != want[0] {
		t.Errorf("Mutations() returns shared storage: a caller's change shows in the next call")
	}
}

func TestNewChecksOptions(t *testing.T) {
	ck := &clock{t: time.Unix(1_800_000_000, 0)}
	if _, err := goodas.New(baseOptions("http://127.0.0.1:1", ck)); err != nil {
		t.Fatalf("New(valid options): %v", err)
	}
	for _, m := range goodas.Mutations() {
		o := baseOptions("http://127.0.0.1:1", ck)
		o.Mutations = []string{m}
		if _, err := goodas.New(o); err != nil {
			t.Errorf("New(mutation %q): %v", m, err)
		}
	}
	bad := map[string]func(*goodas.Options){
		"empty issuer":        func(o *goodas.Options) { o.Issuer = "" },
		"unknown mutation":    func(o *goodas.Options) { o.Mutations = []string{"no-such-mutation"} },
		"duplicate client id": func(o *goodas.Options) { o.Clients = append(o.Clients, goodas.Client{ID: "agent-a", Secret: "x"}) },
		"empty client id":     func(o *goodas.Options) { o.Clients = append(o.Clients, goodas.Client{Secret: "x"}) },
		"duplicate username":  func(o *goodas.Options) { o.Users = append(o.Users, goodas.User{Username: "user-1", Password: "x"}) },
		"negative act depth":  func(o *goodas.Options) { o.MaxActDepth = -1 },
	}
	for name, edit := range bad {
		o := baseOptions("http://127.0.0.1:1", ck)
		edit(&o)
		if s, err := goodas.New(o); err == nil || s != nil {
			t.Errorf("New(%s) = %v, %v; want nil and an error", name, s, err)
		}
	}
}

func TestEndpointBasics(t *testing.T) {
	w := newWorld(t)
	okForm := form("grant_type", "client_credentials")

	r := w.post("agent-a", okForm)
	if r.status != http.StatusOK {
		t.Fatalf("client credentials: status %d body %s", r.status, r.raw)
	}
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if r := w.send(method, goodas.PathToken, basic("agent-a", secrets["agent-a"]), ""); r.status != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: status %d, want 405", method, goodas.PathToken, r.status)
		}
	}
	if r := w.send(http.MethodPost, "/no-such-path", basic("agent-a", secrets["agent-a"]), okForm.Encode()); r.status != http.StatusNotFound {
		t.Errorf("POST /no-such-path: status %d, want 404", r.status)
	}

	big := form("grant_type", "client_credentials", "scope", strings.Repeat("a", 40_000))
	r = w.post("agent-a", big)
	wantError(t, r, http.StatusRequestEntityTooLarge, "invalid_request")
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("error response Cache-Control = %q, want no-store", cc)
	}
	// The server still answers after the oversized request.
	if r := w.post("agent-a", okForm); r.status != http.StatusOK {
		t.Errorf("request after the oversized one: status %d, want 200", r.status)
	}

	wantError(t, w.send(http.MethodPost, goodas.PathToken, basic("agent-a", secrets["agent-a"]), "grant_type=%zz"),
		http.StatusBadRequest, "invalid_request")
	wantError(t, w.post("agent-a", form()), http.StatusBadRequest, "invalid_request")
	wantError(t, w.post("agent-a", form("grant_type", "authorization_code", "code", "x")),
		http.StatusBadRequest, "unsupported_grant_type")
	wantError(t, w.post("agent-a", form("grant_type", "refresh_token", "refresh_token", "x")),
		http.StatusBadRequest, "unsupported_grant_type")
}

func TestClientAuthentication(t *testing.T) {
	w := newWorld(t)
	cc := form("grant_type", "client_credentials")
	post := func(auth string, extra ...string) resp {
		f := form(extra...)
		f.Set("grant_type", "client_credentials")
		return w.send(http.MethodPost, goodas.PathToken, auth, f.Encode())
	}

	if r := w.post("agent-a", cc); r.status != http.StatusOK {
		t.Errorf("Basic auth: status %d, want 200", r.status)
	}
	if r := post("", "client_id", "agent-b", "client_secret", secrets["agent-b"]); r.status != http.StatusOK {
		t.Errorf("client_id and client_secret in the form: status %d, want 200 (%s)", r.status, r.raw)
	} else if sub := claims(t, w.token(r, "form auth"))["sub"]; sub != "agent-b" {
		t.Errorf("form auth token sub = %v, want agent-b", sub)
	}
	// RFC 6749 section 2.3.1: id and secret are form-urlencoded inside the Basic credentials.
	if r := w.post(oddClient, cc); r.status != http.StatusOK {
		t.Errorf("Basic auth with form-urlencoded id and secret: status %d, want 200 (%s)", r.status, r.raw)
	} else if sub := claims(t, w.token(r, "odd client"))["sub"]; sub != oddClient {
		t.Errorf("odd client token sub = %v, want %q", sub, oddClient)
	}

	wantError(t, post(""), http.StatusUnauthorized, "invalid_client")
	wantError(t, post(basic("agent-a", "wrong")), http.StatusUnauthorized, "invalid_client")
	wantError(t, post(basic("agent-a", "")), http.StatusUnauthorized, "invalid_client")
	wantError(t, post(basic("nobody", "secret-a")), http.StatusUnauthorized, "invalid_client")
	wantError(t, post(basic("agent-a", secrets["agent-b"])), http.StatusUnauthorized, "invalid_client")
	wantError(t, post("Basic !!!not-base64!!!"), http.StatusUnauthorized, "invalid_client")
	wantError(t, post("Bearer abc"), http.StatusUnauthorized, "invalid_client")
	wantError(t, post("", "client_id", "agent-a", "client_secret", "wrong"), http.StatusUnauthorized, "invalid_client")
	wantError(t, post("", "client_id", "agent-a"), http.StatusUnauthorized, "invalid_client")
	// Authentication comes before the grant: a bad client never learns whether the grant is supported.
	wantError(t, w.send(http.MethodPost, goodas.PathToken, basic("agent-a", "wrong"), "grant_type=nonsense"),
		http.StatusUnauthorized, "invalid_client")
}

var jtiPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

func TestPasswordGrant(t *testing.T) {
	w := newWorld(t)
	now := w.clock.Now().Unix()

	r := w.post("agent-a", form("grant_type", "password", "username", "user-1", "password", "pw-1"))
	tok := w.token(r, "password grant")
	if r.body["token_type"] != "Bearer" {
		t.Errorf("token_type = %v, want Bearer", r.body["token_type"])
	}
	if got := num(t, r.body["expires_in"]); got != 300 {
		t.Errorf("expires_in = %d, want 300", got)
	}
	if r.body["scope"] != "read write" {
		t.Errorf("response scope = %v, want \"read write\"", r.body["scope"])
	}
	if _, ok := r.body["issued_token_type"]; ok {
		t.Errorf("a password grant response carries issued_token_type")
	}

	h, _, err := jwtutil.Parse(tok)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if h["alg"] != "RS256" {
		t.Errorf("header alg = %v, want RS256", h["alg"])
	}
	c := claims(t, tok)
	for k, want := range map[string]any{"iss": w.issuer, "sub": "user-1", "client_id": "agent-a", "scope": "read write"} {
		if c[k] != want {
			t.Errorf("claim %s = %v, want %v", k, c[k], want)
		}
	}
	if aud := audList(c["aud"]); !equalStrings(aud, []string{w.issuer}) {
		t.Errorf("aud = %v, want the issuer", c["aud"])
	}
	if iat, exp := num(t, c["iat"]), num(t, c["exp"]); iat != now || exp != now+300 {
		t.Errorf("iat, exp = %d, %d; want %d, %d", iat, exp, now, now+300)
	}
	jti, _ := c["jti"].(string)
	if !jtiPattern.MatchString(jti) {
		t.Errorf("jti = %q, want 16 lower-case hex characters", jti)
	}
	mayAct, _ := c["may_act"].(map[string]any)
	if len(mayAct) != 1 || mayAct["sub"] != "agent-a" {
		t.Errorf("may_act = %v, want {\"sub\":\"agent-a\"}", c["may_act"])
	}
	if _, ok := c["act"]; ok {
		t.Errorf("a password grant token carries act")
	}

	other := claims(t, w.password("agent-a", "user-1"))
	if other["jti"] == jti {
		t.Errorf("two tokens share jti %q", jti)
	}
	if _, ok := claims(t, w.password("agent-b", "user-2"))["may_act"]; ok {
		t.Errorf("user-2 has no MayAct but its token carries may_act")
	}

	r = w.post("agent-a", form("grant_type", "password", "username", "user-1", "password", "pw-1", "scope", "write"))
	if c := claims(t, w.token(r, "password grant with scope")); c["scope"] != "write" || r.body["scope"] != "write" {
		t.Errorf("requested scope write: claim %v, response %v", c["scope"], r.body["scope"])
	}

	r = w.post("adc-short", form("grant_type", "password", "username", "user-2", "password", "pw-2"))
	c = claims(t, w.token(r, "password grant through adc-short"))
	if num(t, r.body["expires_in"]) != 1 || num(t, c["exp"]) != now+1 {
		t.Errorf("client TTL 1s: expires_in %v, exp-iat %d; want 1, 1", r.body["expires_in"], num(t, c["exp"])-now)
	}

	wantError(t, w.post("agent-a", form("grant_type", "password", "username", "user-1", "password", "pw-1", "scope", "read admin")),
		http.StatusBadRequest, "invalid_scope")
	wantError(t, w.post("agent-a", form("grant_type", "password", "username", "user-1", "password", "pw-2")),
		http.StatusBadRequest, "invalid_grant")
	wantError(t, w.post("agent-a", form("grant_type", "password", "username", "nobody", "password", "pw-1")),
		http.StatusBadRequest, "invalid_grant")
	wantError(t, w.post("agent-a", form("grant_type", "password", "username", "user-1")),
		http.StatusBadRequest, "invalid_grant")
	wantError(t, w.post("agent-a", form("grant_type", "password", "password", "pw-1")),
		http.StatusBadRequest, "invalid_grant")
}

func TestClientCredentialsGrant(t *testing.T) {
	w := newWorld(t)
	r := w.post("agent-b", form("grant_type", "client_credentials"))
	c := claims(t, w.token(r, "client credentials"))
	for k, want := range map[string]any{"iss": w.issuer, "sub": "agent-b", "client_id": "agent-b"} {
		if c[k] != want {
			t.Errorf("claim %s = %v, want %v", k, c[k], want)
		}
	}
	if aud := audList(c["aud"]); !equalStrings(aud, []string{w.issuer}) {
		t.Errorf("aud = %v, want the issuer", c["aud"])
	}
	for _, k := range []string{"scope", "may_act", "act"} {
		if _, ok := c[k]; ok {
			t.Errorf("a client credentials token carries %s", k)
		}
	}
	if _, ok := r.body["scope"]; ok {
		t.Errorf("response carries scope %v although the token has none", r.body["scope"])
	}
	if r.body["token_type"] != "Bearer" || num(t, r.body["expires_in"]) != 300 {
		t.Errorf("token_type %v expires_in %v, want Bearer 300", r.body["token_type"], r.body["expires_in"])
	}
	// A scope parameter is not part of this grant here: it is ignored.
	r = w.post("agent-b", form("grant_type", "client_credentials", "scope", "read"))
	if _, ok := claims(t, w.token(r, "client credentials with scope"))["scope"]; ok {
		t.Errorf("client credentials with a scope parameter issued a scope")
	}
}

func TestExchangeImpersonation(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a", "user-1")
	now := w.clock.Now().Unix()

	r := w.post("agent-a", xform(subject))
	tok := w.token(r, "exchange")
	if r.body["issued_token_type"] != typeAccess {
		t.Errorf("issued_token_type = %v, want %s", r.body["issued_token_type"], typeAccess)
	}
	if r.body["token_type"] != "Bearer" || num(t, r.body["expires_in"]) != 300 || r.body["scope"] != "read write" {
		t.Errorf("token_type %v expires_in %v scope %v; want Bearer 300 \"read write\"",
			r.body["token_type"], r.body["expires_in"], r.body["scope"])
	}
	c := claims(t, tok)
	for k, want := range map[string]any{"iss": w.issuer, "sub": "user-1", "client_id": "agent-a", "scope": "read write"} {
		if c[k] != want {
			t.Errorf("claim %s = %v, want %v", k, c[k], want)
		}
	}
	if aud := audList(c["aud"]); !equalStrings(aud, []string{w.issuer}) {
		t.Errorf("aud = %v, want the issuer when no target is named", c["aud"])
	}
	if num(t, c["iat"]) != now || num(t, c["exp"]) != now+300 {
		t.Errorf("iat, exp = %v, %v; want %d, %d", c["iat"], c["exp"], now, now+300)
	}
	if jti, _ := c["jti"].(string); !jtiPattern.MatchString(jti) || jti == claims(t, subject)["jti"] {
		t.Errorf("jti = %q: want a fresh 16 hex value", jti)
	}
	for _, k := range []string{"act", "may_act"} {
		if _, ok := c[k]; ok {
			t.Errorf("impersonation token of a may_act subject carries %s", k)
		}
	}

	// The issued token is itself a valid subject token, and the jwt type URN is accepted.
	f := xform(tok)
	f.Set("subject_token_type", typeJWT)
	f.Set("requested_token_type", typeJWT)
	if r := w.post("agent-b", f); r.status != http.StatusOK {
		t.Errorf("exchange of an exchanged token with the jwt type: status %d (%s)", r.status, r.raw)
	} else if c := claims(t, w.token(r, "second exchange")); c["client_id"] != "agent-b" || c["sub"] != "user-1" {
		t.Errorf("second exchange: client_id %v sub %v, want agent-b user-1", c["client_id"], c["sub"])
	}
}

func TestExchangeParameterChecks(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a", "user-1")
	actor := w.clientToken("agent-a")

	if r := w.post("agent-a", withActor(xform(subject), actor)); r.status != http.StatusOK {
		t.Fatalf("control exchange with an actor token: status %d (%s)", r.status, r.raw)
	}
	del := func(v url.Values, keys ...string) url.Values {
		for _, k := range keys {
			v.Del(k)
		}
		return v
	}
	cases := map[string]url.Values{
		"no subject_token":                         del(xform(subject), "subject_token"),
		"empty subject_token":                      xform(""),
		"no subject_token_type":                    del(xform(subject), "subject_token_type"),
		"no subject_token and no type":             del(xform(subject), "subject_token", "subject_token_type"),
		"subject_token_type id_token":              xform(subject, "subject_token_type", typeIDToken),
		"subject_token_type nonsense":              xform(subject, "subject_token_type", "jwt"),
		"actor_token without actor_token_type":     xform(subject, "actor_token", actor),
		"actor_token_type without actor_token":     xform(subject, "actor_token_type", typeAccess),
		"actor_token_type id_token":                xform(subject, "actor_token", actor, "actor_token_type", typeIDToken),
		"requested_token_type id_token":            xform(subject, "requested_token_type", typeIDToken),
		"requested_token_type saml2 with an actor": withActor(xform(subject, "requested_token_type", "urn:ietf:params:oauth:token-type:saml2"), actor),
	}
	for name, f := range cases {
		wantErrorNamed(t, name, w.post("agent-a", f), http.StatusBadRequest, "invalid_request")
	}
}

func wantErrorNamed(t *testing.T, name string, r resp, status int, code string) {
	t.Helper()
	got, _ := r.body["error"].(string)
	if r.status != status || got != code {
		t.Errorf("%s: status %d error %q, want %d %q (body %s)", name, r.status, got, status, code, r.raw)
	}
}

func TestExchangeSubjectTokenChecks(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a", "user-2")

	// Signature.
	forged := forge(t, w.forgedClaims("user-2", "agent-a", time.Hour))
	wantErrorNamed(t, "subject token signed by another key", w.post("agent-a", xform(forged)), http.StatusBadRequest, "invalid_request")
	wantErrorNamed(t, "garbage subject token", w.post("agent-a", xform("not-a-jwt")), http.StatusBadRequest, "invalid_request")
	if none, err := jwtutil.AlgNone(w.forgedClaims("user-2", "agent-a", time.Hour)); err != nil {
		t.Errorf("jwtutil.AlgNone: %v", err)
	} else {
		wantErrorNamed(t, "alg none subject token", w.post("agent-a", xform(none)), http.StatusBadRequest, "invalid_request")
	}
	if stripped, err := jwtutil.StripSignature(subject); err != nil {
		t.Errorf("jwtutil.StripSignature: %v", err)
	} else {
		wantErrorNamed(t, "subject token without its signature", w.post("agent-a", xform(stripped)), http.StatusBadRequest, "invalid_request")
	}

	// Audience: the issuer, the client's own id, or an audience the client serves.
	forA := w.token(w.post("agent-a", xform(subject, "audience", rsA)), "exchange for rs_a")
	wantErrorNamed(t, "token for rs_a presented by agent-b", w.post("agent-b", xform(forA)), http.StatusBadRequest, "invalid_request")
	wantErrorNamed(t, "token for rs_a presented by agent-b for rs_b", w.post("agent-b", xform(forA, "audience", rsB)), http.StatusBadRequest, "invalid_request")
	wantErrorNamed(t, "token for rs_a presented again by agent-a", w.post("agent-a", xform(forA)), http.StatusBadRequest, "invalid_request")
	r := w.post("rs-a", xform(forA, "audience", sinkAud))
	if c := claims(t, w.token(r, "token for rs_a presented by the client that serves rs_a")); !equalStrings(audList(c["aud"]), []string{sinkAud}) {
		t.Errorf("downstream exchange aud = %v, want %s", c["aud"], sinkAud)
	}
	forB := w.token(w.post("agent-a", xform(subject, "audience", "agent-b")), "exchange for the next hop agent-b")
	if r := w.post("agent-b", xform(forB)); r.status != http.StatusOK {
		t.Errorf("token whose aud is the presenting client: status %d (%s)", r.status, r.raw)
	}
	wantErrorNamed(t, "token for agent-b presented by adc-short", w.post("adc-short", xform(forB)), http.StatusBadRequest, "invalid_request")

	// Expiry: valid while exp > now, expired from exp == now.
	w.clock.Add(goodas.DefaultTTL - time.Second)
	if r := w.post("agent-a", xform(subject)); r.status != http.StatusOK {
		t.Errorf("one second before exp: status %d, want 200 (%s)", r.status, r.raw)
	}
	w.clock.Add(time.Second)
	wantErrorNamed(t, "subject token at exp", w.post("agent-a", xform(subject)), http.StatusBadRequest, "invalid_request")
	w.clock.Add(time.Hour)
	wantErrorNamed(t, "subject token long after exp", w.post("agent-a", xform(subject)), http.StatusBadRequest, "invalid_request")
}

func TestExchangeActorTokenChecks(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a", "user-2")

	r := w.post("agent-a", withActor(xform(subject), w.clientToken("agent-a")))
	c := claims(t, w.token(r, "delegated exchange"))
	act, _ := c["act"].(map[string]any)
	if len(act) != 1 || act["sub"] != "agent-a" {
		t.Errorf("act = %v, want exactly {\"sub\":\"agent-a\"}", c["act"])
	}
	if c["sub"] != "user-2" || c["client_id"] != "agent-a" {
		t.Errorf("sub %v client_id %v, want user-2 agent-a", c["sub"], c["client_id"])
	}

	forged := forge(t, w.forgedClaims("agent-a", "agent-a", time.Hour))
	wantErrorNamed(t, "actor token signed by another key", w.post("agent-a", withActor(xform(subject), forged)), http.StatusBadRequest, "invalid_request")
	wantErrorNamed(t, "garbage actor token", w.post("agent-a", withActor(xform(subject), "x.y.z")), http.StatusBadRequest, "invalid_request")
	wantErrorNamed(t, "actor token issued to agent-b, presented by agent-a",
		w.post("agent-a", withActor(xform(subject), w.clientToken("agent-b"))), http.StatusBadRequest, "invalid_request")

	// A user's token is a valid actor token only for the client it was issued to; its sub is then the actor.
	userActor := w.password("agent-b", "user-1")
	r = w.post("agent-b", withActor(xform(subject), userActor))
	if got := chain(claims(t, w.token(r, "user token as actor token"))); !equalStrings(got, []string{"user-1"}) {
		t.Errorf("act chain = %v, want [user-1]", got)
	}

	short := w.clientToken("adc-short")
	if r := w.post("adc-short", withActor(xform(subject), short)); r.status != http.StatusOK {
		t.Errorf("fresh short-lived actor token: status %d (%s)", r.status, r.raw)
	}
	w.clock.Add(time.Second)
	wantErrorNamed(t, "actor token at exp", w.post("adc-short", withActor(xform(subject), short)), http.StatusBadRequest, "invalid_request")
	if r := w.post("adc-short", xform(subject)); r.status != http.StatusOK {
		t.Errorf("the same exchange without the expired actor token: status %d, want 200", r.status)
	}
}

func TestExchangeMayAct(t *testing.T) {
	w := newWorld(t)
	restricted := w.password("agent-a", "user-1") // may_act names agent-a
	free := w.password("agent-a", "user-2")       // no may_act

	wantErrorNamed(t, "agent-b acts on a token whose may_act names agent-a", w.hop("agent-b", restricted, ""), http.StatusBadRequest, "invalid_request")
	if got := chain(claims(t, w.token(w.hop("agent-a", restricted, ""), "agent-a acts on its may_act token"))); !equalStrings(got, []string{"agent-a"}) {
		t.Errorf("act chain = %v, want [agent-a]", got)
	}
	if r := w.post("agent-b", xform(restricted)); r.status != http.StatusOK {
		t.Errorf("exchange without an actor token is not subject to may_act: status %d (%s)", r.status, r.raw)
	}
	if got := chain(claims(t, w.token(w.hop("agent-b", free, ""), "agent-b acts on a token without may_act"))); !equalStrings(got, []string{"agent-b"}) {
		t.Errorf("act chain = %v, want [agent-b]", got)
	}
	// may_act is never copied, so the next hop is free.
	t1 := w.token(w.hop("agent-a", restricted, "agent-b"), "hop 1")
	if _, ok := claims(t, t1)["may_act"]; ok {
		t.Errorf("an exchanged token carries may_act")
	}
	if got := chain(claims(t, w.token(w.hop("agent-b", t1, ""), "hop 2"))); !equalStrings(got, []string{"agent-b", "agent-a"}) {
		t.Errorf("act chain = %v, want [agent-b agent-a]", got)
	}
}

func TestExchangeTargets(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a", "user-2")
	ok := []struct {
		name   string
		client string
		pairs  []string
		aud    []string
		str    bool // aud must be a JSON string
	}{
		{"audience rs_a", "agent-a", []string{"audience", rsA}, []string{rsA}, true},
		{"resource rs_b", "agent-a", []string{"resource", rsB}, []string{rsB}, true},
		{"resource with a path-less absolute URI the client may request", "agent-b", []string{"resource", rsB}, []string{rsB}, true},
		{"two audiences", "agent-a", []string{"audience", rsA, "audience", rsB}, []string{rsA, rsB}, false},
		{"audience then resource", "agent-a", []string{"resource", rsA, "audience", rsB}, []string{rsB, rsA}, false},
		{"the same target twice", "agent-a", []string{"audience", rsA, "resource", rsA}, []string{rsA}, true},
		{"a client id as the next hop", "agent-a", []string{"audience", "agent-b"}, []string{"agent-b"}, true},
		{"a client id is never subject to MayRequest", "agent-b", []string{"audience", "agent-a"}, []string{"agent-a"}, true},
	}
	for _, tc := range ok {
		r := w.post(tc.client, xform(subject, tc.pairs...))
		if r.status != http.StatusOK {
			t.Errorf("%s: status %d (%s), want 200", tc.name, r.status, r.raw)
			continue
		}
		c := claims(t, w.token(r, tc.name))
		if !equalStrings(audList(c["aud"]), tc.aud) {
			t.Errorf("%s: aud = %v, want %v", tc.name, c["aud"], tc.aud)
		}
		if _, isString := c["aud"].(string); isString != tc.str {
			t.Errorf("%s: aud is %T, want string=%v", tc.name, c["aud"], tc.str)
		}
	}
	bad := []struct {
		name   string
		client string
		pairs  []string
	}{
		{"unknown audience", "agent-a", []string{"audience", "https://unknown.adc.invalid"}},
		{"unknown resource", "agent-a", []string{"resource", "https://unknown.adc.invalid/api"}},
		{"one known and one unknown audience", "agent-a", []string{"audience", rsA, "audience", "https://unknown.adc.invalid"}},
		{"relative resource", "agent-a", []string{"resource", "rs-b"}},
		{"resource without a scheme", "agent-a", []string{"resource", "//rs-b.example/x"}},
		{"resource with a fragment", "agent-a", []string{"resource", rsB + "#frag"}},
		{"resource with an empty fragment", "agent-a", []string{"resource", rsB + "#"}},
		{"a client id as resource is not an absolute URI", "agent-a", []string{"resource", "agent-b"}},
		{"audience the client may not request", "agent-b", []string{"audience", rsA}},
		{"resource the client may not request", "agent-b", []string{"resource", rsA}},
		{"one allowed and one forbidden audience", "agent-b", []string{"audience", rsB, "audience", rsA}},
		{"an audience only another client may request", "agent-a", []string{"audience", sinkAud}},
	}
	for _, tc := range bad {
		wantErrorNamed(t, tc.name, w.post(tc.client, xform(subject, tc.pairs...)), http.StatusBadRequest, "invalid_target")
	}
}

func TestExchangeScope(t *testing.T) {
	w := newWorld(t)
	full := w.password("agent-a", "user-2")
	readOnly := w.password("agent-a", "user-2", "read")

	check := func(name string, r resp, want string) {
		t.Helper()
		if r.status != http.StatusOK {
			t.Errorf("%s: status %d (%s)", name, r.status, r.raw)
			return
		}
		if c := claims(t, w.token(r, name)); c["scope"] != want || r.body["scope"] != want {
			t.Errorf("%s: claim scope %v, response scope %v; want %q in both", name, c["scope"], r.body["scope"], want)
		}
	}
	check("no scope requested", w.post("agent-a", xform(full)), "read write")
	check("narrower scope requested", w.post("agent-a", xform(full, "scope", "write")), "write")
	check("the whole scope requested", w.post("agent-a", xform(full, "scope", "write read")), "write read")
	check("no scope requested on a narrowed subject", w.post("agent-a", xform(readOnly)), "read")
	wantErrorNamed(t, "scope outside the user's", w.post("agent-a", xform(full, "scope", "read admin")), http.StatusBadRequest, "invalid_scope")
	wantErrorNamed(t, "scope outside the narrowed subject token's", w.post("agent-a", xform(readOnly, "scope", "read write")), http.StatusBadRequest, "invalid_scope")

	// A subject token without scope: nothing may be requested, and the response has no scope member.
	r := w.post("agent-a", xform(w.clientToken("agent-a")))
	if c := claims(t, w.token(r, "exchange of a token without scope")); c["scope"] != nil || r.body["scope"] != nil {
		t.Errorf("no scope anywhere expected: claim %v, response %v", c["scope"], r.body["scope"])
	}
	wantErrorNamed(t, "scope requested on a subject token without scope",
		w.post("agent-a", xform(w.clientToken("agent-a"), "scope", "read")), http.StatusBadRequest, "invalid_scope")
}

func TestExchangeActChain(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a", "user-1")

	t1 := w.token(w.hop("agent-a", subject, "agent-b"), "hop 1")
	t2 := w.token(w.hop("agent-b", t1, "agent-a"), "hop 2")
	c2 := claims(t, t2)
	if got := chain(c2); !equalStrings(got, []string{"agent-b", "agent-a"}) {
		t.Fatalf("after two hops the chain is %v, want [agent-b agent-a] (newest actor outermost)", got)
	}
	outer, _ := c2["act"].(map[string]any)
	inner, _ := outer["act"].(map[string]any)
	if len(outer) != 2 || len(inner) != 1 {
		t.Errorf("act = %v: want {sub, act:{sub}} and nothing else", c2["act"])
	}
	if c2["sub"] != "user-1" || c2["client_id"] != "agent-b" {
		t.Errorf("after two hops sub %v client_id %v, want user-1 agent-b", c2["sub"], c2["client_id"])
	}

	// Without an actor token the chain is copied unchanged.
	r := w.post("agent-a", xform(t2, "audience", rsA))
	if got := chain(claims(t, w.token(r, "exchange without actor of a delegated token"))); !equalStrings(got, []string{"agent-b", "agent-a"}) {
		t.Errorf("chain after an exchange without actor token = %v, want it unchanged", got)
	}

	t3 := w.token(w.hop("agent-a", t2, "agent-b"), "hop 3")
	t4 := w.token(w.hop("agent-b", t3, "agent-a"), "hop 4")
	if got := chain(claims(t, t4)); !equalStrings(got, []string{"agent-b", "agent-a", "agent-b", "agent-a"}) {
		t.Errorf("after four hops the chain is %v", got)
	}
	wantErrorNamed(t, "fifth hop with the default MaxActDepth 4", w.hop("agent-a", t4, "agent-b"), http.StatusBadRequest, "invalid_request")
	if r := w.post("agent-a", xform(t4)); r.status != http.StatusOK {
		t.Errorf("a depth-4 token exchanged without an actor: status %d, want 200 (%s)", r.status, r.raw)
	}
	if r := w.hop("agent-a", subject, ""); r.status != http.StatusOK {
		t.Errorf("the server refuses a normal exchange after the too-deep one: status %d", r.status)
	}

	shallow := newWorldWith(t, func(o *goodas.Options) { o.MaxActDepth = 2 })
	s := shallow.password("agent-a", "user-1")
	s1 := shallow.token(shallow.hop("agent-a", s, "agent-b"), "hop 1 (MaxActDepth 2)")
	s2 := shallow.token(shallow.hop("agent-b", s1, "agent-a"), "hop 2 (MaxActDepth 2)")
	wantErrorNamed(t, "third hop with MaxActDepth 2", shallow.hop("agent-a", s2, ""), http.StatusBadRequest, "invalid_request")
}

func TestUnknownParametersIgnored(t *testing.T) {
	w := newWorld(t)
	subject := w.password("agent-a", "user-1")
	f := withActor(xform(subject, "act", `{"sub":"admin"}`, "may_act", `{"sub":"admin"}`, "sub", "admin", "x-unknown", "1"), w.clientToken("agent-a"))
	tok := w.token(w.post("agent-a", f), "exchange with a client-supplied act")
	c := claims(t, tok)
	if got := chain(c); !equalStrings(got, []string{"agent-a"}) {
		t.Errorf("act chain = %v, want only the verified actor [agent-a]", got)
	}
	if c["sub"] != "user-1" {
		t.Errorf("sub = %v, want user-1", c["sub"])
	}
	for k, v := range c {
		if s, _ := v.(string); s == "admin" {
			t.Errorf("claim %s took the client-supplied value admin", k)
		}
	}
}

func TestConcurrentRequests(t *testing.T) {
	w := newWorld(t)
	actor := w.clientToken("agent-a")
	const n = 24
	jtis := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := w.post("agent-a", form("grant_type", "password", "username", "user-1", "password", "pw-1"))
			subject, _ := r.body["access_token"].(string)
			if r.status != http.StatusOK || subject == "" {
				t.Errorf("goroutine %d: password grant status %d", i, r.status)
				return
			}
			r = w.post("agent-a", withActor(xform(subject, "audience", rsA), actor))
			tok, _ := r.body["access_token"].(string)
			if r.status != http.StatusOK || tok == "" {
				t.Errorf("goroutine %d: exchange status %d (%s)", i, r.status, r.raw)
				return
			}
			_, c, err := jwtutil.Parse(tok)
			if err != nil {
				t.Errorf("goroutine %d: %v", i, err)
				return
			}
			jtis[i], _ = c["jti"].(string)
		}(i)
	}
	wg.Wait()
	seen := map[string]bool{}
	for i, j := range jtis {
		if !jtiPattern.MatchString(j) || seen[j] {
			t.Errorf("goroutine %d: jti %q is malformed or repeated", i, j)
		}
		seen[j] = true
	}
}
