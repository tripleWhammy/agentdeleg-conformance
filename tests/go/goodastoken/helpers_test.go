// Package goodastoken_test is the B09 contract in code: black-box tests of the goodas token endpoint.
package goodastoken_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

const (
	rsA     = "https://rs-a.example"
	rsB     = "https://rs-b.example"
	sinkAud = "https://sink.example"

	grantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeAccess    = "urn:ietf:params:oauth:token-type:access_token"
	typeJWT       = "urn:ietf:params:oauth:token-type:jwt"
	typeIDToken   = "urn:ietf:params:oauth:token-type:id_token"

	oddClient = "odd:client"
)

var secrets = map[string]string{
	"agent-a":   "secret-a",
	"agent-b":   "secret-b",
	"adc-short": "secret-short",
	"rs-a":      "secret-rs",
	oddClient:   "p@ss w+rd/%&=",
}

var passwords = map[string]string{"user-1": "pw-1", "user-2": "pw-2"}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type world struct {
	t      *testing.T
	issuer string
	clock  *clock
}

type resp struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

// newWorld starts a goodas with the test registry and the given mutations.
func newWorld(t *testing.T, muts ...string) *world {
	t.Helper()
	return newWorldWith(t, func(o *goodas.Options) { o.Mutations = muts })
}

func newWorldWith(t *testing.T, edit func(*goodas.Options)) *world {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	ck := &clock{t: time.Unix(1_800_000_000, 0)}
	o := baseOptions("http://"+srv.Listener.Addr().String(), ck)
	if edit != nil {
		edit(&o)
	}
	s, err := goodas.New(o)
	if err != nil {
		srv.Close()
		t.Fatalf("goodas.New: %v", err)
	}
	srv.Config.Handler = s.Handler()
	srv.Start()
	t.Cleanup(srv.Close)
	return &world{t: t, issuer: o.Issuer, clock: ck}
}

func baseOptions(issuer string, ck *clock) goodas.Options {
	return goodas.Options{
		Issuer: issuer,
		Clients: []goodas.Client{
			{ID: "agent-a", Secret: secrets["agent-a"], MayRequest: []string{rsA, rsB}},
			{ID: "agent-b", Secret: secrets["agent-b"], MayRequest: []string{rsB}},
			{ID: "adc-short", Secret: secrets["adc-short"], MayRequest: []string{rsA, rsB}, TTL: time.Second},
			{ID: "rs-a", Secret: secrets["rs-a"], MayRequest: []string{sinkAud}, Serves: []string{rsA}},
			{ID: oddClient, Secret: secrets[oddClient]},
		},
		Users: []goodas.User{
			{Username: "user-1", Password: passwords["user-1"], Scope: []string{"read", "write"}, MayAct: "agent-a"},
			{Username: "user-2", Password: passwords["user-2"], Scope: []string{"read", "write"}},
		},
		Audiences: []string{rsA, rsB, sinkAud},
		Now:       ck.Now,
	}
}

func basic(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))
}

// send never calls t.Fatal, so goroutines may use it.
func (w *world) send(method, path, auth, body string) resp {
	req, err := http.NewRequest(method, w.issuer+path, strings.NewReader(body))
	if err != nil {
		w.t.Errorf("new request: %v", err)
		return resp{}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Errorf("%s %s: %v", method, path, err)
		return resp{}
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := resp{status: res.StatusCode, header: res.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &r.body)
	return r
}

// post sends a form to the token endpoint as client (Basic auth); client "" sends no credentials.
func (w *world) post(client string, form url.Values) resp {
	auth := ""
	if client != "" {
		auth = basic(client, secrets[client])
	}
	return w.send(http.MethodPost, goodas.PathToken, auth, form.Encode())
}

func form(pairs ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	return v
}

// xform is a token exchange form with the given subject token; a pair that names one of the three
// default parameters replaces it, any other pair is added.
func xform(subject string, pairs ...string) url.Values {
	v := url.Values{}
	v.Set("grant_type", grantExchange)
	v.Set("subject_token", subject)
	v.Set("subject_token_type", typeAccess)
	for i := 0; i+1 < len(pairs); i += 2 {
		switch pairs[i] {
		case "grant_type", "subject_token", "subject_token_type":
			v.Set(pairs[i], pairs[i+1])
		default:
			v.Add(pairs[i], pairs[i+1])
		}
	}
	return v
}

func withActor(v url.Values, actor string) url.Values {
	v.Set("actor_token", actor)
	v.Set("actor_token_type", typeAccess)
	return v
}

func (w *world) token(r resp, what string) string {
	w.t.Helper()
	tok, _ := r.body["access_token"].(string)
	if r.status != http.StatusOK || tok == "" {
		w.t.Fatalf("%s: status %d body %s, want 200 with access_token", what, r.status, r.raw)
	}
	return tok
}

func (w *world) password(client, user string, scope ...string) string {
	w.t.Helper()
	f := form("grant_type", "password", "username", user, "password", passwords[user])
	if len(scope) > 0 {
		f.Set("scope", strings.Join(scope, " "))
	}
	return w.token(w.post(client, f), "password grant for "+user+" through "+client)
}

func (w *world) clientToken(client string) string {
	w.t.Helper()
	return w.token(w.post(client, form("grant_type", "client_credentials")), "client credentials for "+client)
}

// hop is a delegated exchange: client acts (with its own actor token) on subject for audience.
func (w *world) hop(client, subject, audience string) resp {
	w.t.Helper()
	f := withActor(xform(subject), w.clientToken(client))
	if audience != "" {
		f.Set("audience", audience)
	}
	return w.post(client, f)
}

func claims(t *testing.T, token string) jwtutil.Claims {
	t.Helper()
	_, c, err := jwtutil.Parse(token)
	if err != nil {
		t.Fatalf("jwtutil.Parse(issued token): %v", err)
	}
	return c
}

func num(t *testing.T, v any) int64 {
	t.Helper()
	switch n := v.(type) {
	case float64:
		return int64(n)
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			t.Fatalf("not an integer: %v", v)
		}
		return i
	case int64:
		return n
	case int:
		return int64(n)
	}
	t.Fatalf("not a number: %#v", v)
	return 0
}

func audList(v any) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
	case []string:
		return a
	case []any:
		out := make([]string, 0, len(a))
		for _, x := range a {
			s, _ := x.(string)
			out = append(out, s)
		}
		return out
	}
	return nil
}

// chain returns the sub of every actor in the act claim, current actor first.
func chain(c jwtutil.Claims) []string {
	var out []string
	act, _ := c["act"].(map[string]any)
	for act != nil {
		s, _ := act["sub"].(string)
		out = append(out, s)
		act, _ = act["act"].(map[string]any)
	}
	return out
}

func wantError(t *testing.T, r resp, status int, code string) {
	t.Helper()
	got, _ := r.body["error"].(string)
	if r.status != status || got != code {
		t.Errorf("status %d error %q, want %d %q (body %s)", r.status, got, status, code, r.raw)
		return
	}
	if d, _ := r.body["error_description"].(string); d == "" {
		t.Errorf("error %q has no error_description (body %s)", code, r.raw)
	}
	if _, ok := r.body["access_token"]; ok {
		t.Errorf("an error response carries access_token (body %s)", r.raw)
	}
}

var (
	forgeOnce sync.Once
	forgeKey  *jwtutil.Key
	forgeErr  error
)

// forge signs claims with a key no server has ever seen (one key per test binary).
func forge(t *testing.T, c jwtutil.Claims) string {
	t.Helper()
	forgeOnce.Do(func() { forgeKey, forgeErr = jwtutil.GenerateKey(jwtutil.RS256) })
	if forgeErr != nil {
		t.Fatalf("jwtutil.GenerateKey: %v", forgeErr)
	}
	tok, err := jwtutil.Sign(forgeKey, c)
	if err != nil {
		t.Fatalf("jwtutil.Sign: %v", err)
	}
	return tok
}

func (w *world) forgedClaims(sub, clientID string, ttl time.Duration) jwtutil.Claims {
	now := w.clock.Now().Unix()
	return jwtutil.Claims{
		"iss": w.issuer, "sub": sub, "aud": w.issuer, "client_id": clientID,
		"iat": now, "exp": now + int64(ttl/time.Second), "jti": "00112233445566ff", "scope": "read write",
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
