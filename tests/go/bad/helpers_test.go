// Package bad_test is the B12 contract in code: black-box tests of the fixture world, its
// variants and the adc-fixture command.
package bad_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/bad"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
)

const (
	grantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeAccess    = "urn:ietf:params:oauth:token-type:access_token"
)

var httpClient = &http.Client{Timeout: 10 * time.Second}

type resp struct {
	status int
	body   map[string]any
	raw    string
}

// world wraps a target and its secrets, however they were obtained.
type world struct {
	t      *testing.T
	target *config.Target
	env    map[string]string
}

func start(t *testing.T, variant string) *bad.Running {
	t.Helper()
	r, err := bad.Start(variant)
	if err != nil || r == nil {
		t.Fatalf("bad.Start(%q) = %v, %v", variant, r, err)
	}
	t.Cleanup(r.Close)
	if r.Target == nil {
		t.Fatalf("bad.Start(%q): Running.Target is nil", variant)
	}
	return r
}

func worldOf(t *testing.T, r *bad.Running) *world {
	return &world{t: t, target: r.Target, env: r.Env}
}

func read(res *http.Response) resp {
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := resp{status: res.StatusCode, raw: string(raw)}
	_ = json.Unmarshal(raw, &r.body)
	return r
}

// tokenRequest posts to the token endpoint as the client with the given target key.
func (w *world) tokenRequest(clientKey string, pairs ...string) resp {
	w.t.Helper()
	c, ok := w.target.Clients[clientKey]
	if !ok {
		w.t.Fatalf("the target has no client %q", clientKey)
	}
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	req, err := http.NewRequest(http.MethodPost, w.target.AuthorizationServer.TokenEndpoint, strings.NewReader(v.Encode()))
	if err != nil {
		w.t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(c.ID, w.env[c.SecretEnv])
	res, err := httpClient.Do(req)
	if err != nil {
		w.t.Fatalf("token request: %v", err)
	}
	return read(res)
}

func (w *world) token(r resp, what string) string {
	w.t.Helper()
	tok, _ := r.body["access_token"].(string)
	if r.status != http.StatusOK || tok == "" {
		w.t.Fatalf("%s: status %d body %s, want 200 with access_token", what, r.status, r.raw)
	}
	return tok
}

func (w *world) passwordGrant(clientKey string) resp {
	w.t.Helper()
	u := w.target.Users["user_1"]
	return w.tokenRequest(clientKey, "grant_type", "password", "username", u.Username, "password", w.env[u.PasswordEnv])
}

func (w *world) userToken(clientKey string) string {
	w.t.Helper()
	return w.token(w.passwordGrant(clientKey), "password grant for user_1 through "+clientKey)
}

// hop: the client acts, with its own actor token, on subject for audience.
func (w *world) hop(clientKey, subject, audience string) resp {
	w.t.Helper()
	actor := w.token(w.tokenRequest(clientKey, "grant_type", "client_credentials"), "client credentials for "+clientKey)
	return w.tokenRequest(clientKey, "grant_type", grantExchange, "subject_token", subject, "subject_token_type", typeAccess,
		"actor_token", actor, "actor_token_type", typeAccess, "audience", audience)
}

func (w *world) mustHop(clientKey, subject, audience string) string {
	w.t.Helper()
	return w.token(w.hop(clientKey, subject, audience), "exchange by "+clientKey+" for "+audience)
}

// resource calls GET /resource on a resource server; token "" sends no Authorization header.
func (w *world) resource(rsKey, token string) resp {
	w.t.Helper()
	req, err := http.NewRequest(http.MethodGet, w.target.ResourceServers[rsKey].URL+"/resource", nil)
	if err != nil {
		w.t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := httpClient.Do(req)
	if err != nil {
		w.t.Fatalf("GET %s /resource: %v", rsKey, err)
	}
	return read(res)
}

// payload decodes the claims of a JWT without verifying it.
func payload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("JWT payload: %v", err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("JWT payload: %v", err)
	}
	return c
}

// expected reads tests/data/variants.json: variant name to (test id to status).
func expected(t *testing.T) map[string]map[string]string {
	t.Helper()
	raw, err := os.ReadFile("../../data/variants.json")
	if err != nil {
		t.Fatalf("read the variant table: %v", err)
	}
	var m map[string]map[string]string
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		t.Fatalf("variant table: %v (%d entries)", err, len(m))
	}
	return m
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func loopback(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.Path == ""
}
