// Package goodasmeta_test is the B10 contract in code: black-box tests of the goodas JWKS,
// metadata, introspection and revocation endpoints.
package goodasmeta_test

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
	rsA = "https://rs-a.example"
	rsB = "https://rs-b.example"

	grantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeAccess    = "urn:ietf:params:oauth:token-type:access_token"
)

var secrets = map[string]string{"agent-a": "secret-a", "agent-b": "secret-b", "adc-short": "secret-short", "nobody": "nope"}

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

func newWorld(t *testing.T, muts ...string) *world {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	ck := &clock{t: time.Unix(1_800_000_000, 0)}
	issuer := "http://" + srv.Listener.Addr().String()
	s, err := goodas.New(goodas.Options{
		Issuer: issuer,
		Clients: []goodas.Client{
			{ID: "agent-a", Secret: secrets["agent-a"], MayRequest: []string{rsA, rsB}},
			{ID: "agent-b", Secret: secrets["agent-b"], MayRequest: []string{rsB}},
			{ID: "adc-short", Secret: secrets["adc-short"], MayRequest: []string{rsA, rsB}, TTL: time.Second},
		},
		Users: []goodas.User{
			{Username: "user-1", Password: "pw-1", Scope: []string{"read", "write"}, MayAct: "agent-a"},
		},
		Audiences: []string{rsA, rsB},
		Mutations: muts,
		Now:       ck.Now,
	})
	if err != nil {
		srv.Close()
		t.Fatalf("goodas.New: %v", err)
	}
	srv.Config.Handler = s.Handler()
	srv.Start()
	t.Cleanup(srv.Close)
	return &world{t: t, issuer: issuer, clock: ck}
}

// send never calls t.Fatal, so goroutines may use it. client "" sends no credentials.
func (w *world) send(method, path, client string, form url.Values) resp {
	req, err := http.NewRequest(method, w.issuer+path, strings.NewReader(form.Encode()))
	if err != nil {
		w.t.Errorf("new request: %v", err)
		return resp{}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if client != "" {
		cred := url.QueryEscape(client) + ":" + url.QueryEscape(secrets[client])
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cred)))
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

func (w *world) post(path, client string, pairs ...string) resp {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	return w.send(http.MethodPost, path, client, v)
}

func (w *world) token(r resp, what string) string {
	w.t.Helper()
	tok, _ := r.body["access_token"].(string)
	if r.status != http.StatusOK || tok == "" {
		w.t.Fatalf("%s: status %d body %s, want 200 with access_token", what, r.status, r.raw)
	}
	return tok
}

func (w *world) password(client string) string {
	w.t.Helper()
	return w.token(w.post(goodas.PathToken, client, "grant_type", "password", "username", "user-1", "password", "pw-1"),
		"password grant through "+client)
}

func (w *world) clientToken(client string) string {
	w.t.Helper()
	return w.token(w.post(goodas.PathToken, client, "grant_type", "client_credentials"), "client credentials for "+client)
}

// exchange sends a token exchange; actor "" means no actor token.
func (w *world) exchange(client, subject, actor string, pairs ...string) resp {
	args := append([]string{"grant_type", grantExchange, "subject_token", subject, "subject_token_type", typeAccess}, pairs...)
	if actor != "" {
		args = append(args, "actor_token", actor, "actor_token_type", typeAccess)
	}
	return w.post(goodas.PathToken, client, args...)
}

func (w *world) introspect(client, token string) resp {
	return w.post(goodas.PathIntrospect, client, "token", token)
}

func (w *world) revoke(client, token string) resp {
	return w.post(goodas.PathRevoke, client, "token", token)
}

func claims(t *testing.T, token string) jwtutil.Claims {
	t.Helper()
	_, c, err := jwtutil.Parse(token)
	if err != nil {
		t.Fatalf("jwtutil.Parse(issued token): %v", err)
	}
	return c
}

func num(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	case int64:
		return n
	case int:
		return int64(n)
	}
	return -1
}

func wantError(t *testing.T, name string, r resp, status int, code string) {
	t.Helper()
	got, _ := r.body["error"].(string)
	if r.status != status || got != code {
		t.Errorf("%s: status %d error %q, want %d %q (body %s)", name, r.status, got, status, code, r.raw)
	}
}

// wantInactive checks for exactly {"active":false}.
func wantInactive(t *testing.T, name string, r resp) {
	t.Helper()
	if r.status != http.StatusOK || len(r.body) != 1 || r.body["active"] != false {
		t.Errorf("%s: status %d body %s, want 200 and exactly {\"active\":false}", name, r.status, r.raw)
	}
}

func wantActive(t *testing.T, name string, r resp) {
	t.Helper()
	if r.status != http.StatusOK || r.body["active"] != true {
		t.Errorf("%s: status %d body %s, want 200 and active true", name, r.status, r.raw)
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
