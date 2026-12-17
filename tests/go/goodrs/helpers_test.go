// Package goodrs_test is the B11 contract in code: black-box tests of the goodrs and echosink
// fixtures, against a real goodas.
package goodrs_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/echosink"
	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodrs"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

const (
	rsAud    = "https://rs.example"
	otherAud = "https://other.example"
	sinkAud  = "https://sink.example"

	grantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeAccess    = "urn:ietf:params:oauth:token-type:access_token"

	rsClient = "rs-a"
)

var secrets = map[string]string{"agent-a": "secret-a", "agent-b": "secret-b", rsClient: "secret-rs"}

// world is a running goodas (real clock) and an echo sink.
type world struct {
	t       *testing.T
	issuer  string
	sink    *echosink.Server
	sinkURL string
}

type resp struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	issuer := "http://" + srv.Listener.Addr().String()
	as, err := goodas.New(goodas.Options{
		Issuer: issuer,
		Clients: []goodas.Client{
			{ID: "agent-a", Secret: secrets["agent-a"], MayRequest: []string{rsAud, otherAud}},
			{ID: "agent-b", Secret: secrets["agent-b"], MayRequest: []string{rsAud}},
			{ID: rsClient, Secret: secrets[rsClient], MayRequest: []string{sinkAud}, Serves: []string{rsAud}},
		},
		Users:     []goodas.User{{Username: "user-1", Password: "pw-1", Scope: []string{"read"}}},
		Audiences: []string{rsAud, otherAud, sinkAud},
	})
	if err != nil {
		srv.Close()
		t.Fatalf("goodas.New: %v", err)
	}
	srv.Config.Handler = as.Handler()
	srv.Start()
	t.Cleanup(srv.Close)
	sink := echosink.New()
	sinkSrv := httptest.NewServer(sink.Handler())
	t.Cleanup(sinkSrv.Close)
	return &world{t: t, issuer: issuer, sink: sink, sinkURL: sinkSrv.URL}
}

func (w *world) options() goodrs.Options {
	return goodrs.Options{
		Audience:    rsAud,
		Issuer:      w.issuer,
		JWKSURL:     w.issuer + goodas.PathJWKS,
		AllowActors: []string{"agent-a"},
	}
}

func (w *world) downstream() *goodrs.Downstream {
	return &goodrs.Downstream{
		TokenEndpoint: w.issuer + goodas.PathToken,
		ClientID:      rsClient,
		ClientSecret:  secrets[rsClient],
		Audience:      sinkAud,
		URL:           w.sinkURL,
	}
}

// startRS serves a goodrs built from the world's options after edit.
func (w *world) startRS(edit func(*goodrs.Options)) string {
	w.t.Helper()
	o := w.options()
	if edit != nil {
		edit(&o)
	}
	rs, err := goodrs.New(o)
	if err != nil {
		w.t.Fatalf("goodrs.New: %v", err)
	}
	srv := httptest.NewServer(rs.Handler())
	w.t.Cleanup(srv.Close)
	return srv.URL
}

func read(res *http.Response) resp {
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := resp{status: res.StatusCode, header: res.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &r.body)
	return r
}

// tokenRequest never calls t.Fatal.
func (w *world) tokenRequest(client string, pairs ...string) resp {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	req, err := http.NewRequest(http.MethodPost, w.issuer+goodas.PathToken, strings.NewReader(v.Encode()))
	if err != nil {
		w.t.Errorf("new request: %v", err)
		return resp{}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(client, secrets[client])
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Errorf("token request: %v", err)
		return resp{}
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

func (w *world) userToken() string {
	w.t.Helper()
	return w.token(w.tokenRequest("agent-a", "grant_type", "password", "username", "user-1", "password", "pw-1"), "password grant")
}

// hop: client acts, with its own actor token, on subject for audience.
func (w *world) hop(client, subject, audience string) string {
	w.t.Helper()
	actor := w.token(w.tokenRequest(client, "grant_type", "client_credentials"), "client credentials for "+client)
	return w.token(w.tokenRequest(client, "grant_type", grantExchange, "subject_token", subject, "subject_token_type", typeAccess,
		"actor_token", actor, "actor_token_type", typeAccess, "audience", audience), "exchange by "+client+" for "+audience)
}

// delegated is a one-hop token for audience whose current actor is client.
func (w *world) delegated(client, audience string) string {
	w.t.Helper()
	return w.hop(client, w.userToken(), audience)
}

// chained is a two-hop token for audience: prior actor first, then current.
func (w *world) chained(prior, current, audience string) string {
	w.t.Helper()
	return w.hop(current, w.hop(prior, w.userToken(), current), audience)
}

// get calls the resource server; token "" sends no Authorization header. It never calls t.Fatal.
func (w *world) get(base, token string) resp {
	return w.do(http.MethodGet, base+goodrs.PathResource, authHeader(token))
}

func authHeader(token string) string {
	if token == "" {
		return ""
	}
	return "Bearer " + token
}

func (w *world) do(method, target, authorization string) resp {
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		w.t.Errorf("new request: %v", err)
		return resp{}
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Errorf("%s %s: %v", method, target, err)
		return resp{}
	}
	return read(res)
}

func claims(t *testing.T, token string) jwtutil.Claims {
	t.Helper()
	_, c, err := jwtutil.Parse(token)
	if err != nil {
		t.Fatalf("jwtutil.Parse: %v", err)
	}
	return c
}

func audList(v any) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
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

var (
	forgeOnce sync.Once
	forgeKey  *jwtutil.Key
	forgeErr  error
)

// forge signs claims with a key the authorization server has never seen.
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

func wantStatus(t *testing.T, name string, r resp, status int) {
	t.Helper()
	if r.status != status {
		t.Errorf("%s: status %d, want %d (body %s)", name, r.status, status, r.raw)
	}
}

// wantInvalidToken is a 401 that says the token itself was refused.
func wantInvalidToken(t *testing.T, name string, r resp) {
	t.Helper()
	if got := r.header.Get("WWW-Authenticate"); r.status != http.StatusUnauthorized || got != `Bearer error="invalid_token"` {
		t.Errorf("%s: status %d WWW-Authenticate %q, want 401 and Bearer error=\"invalid_token\"", name, r.status, got)
	}
}
