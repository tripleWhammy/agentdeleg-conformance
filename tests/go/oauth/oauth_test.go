// Black-box tests of internal/oauth (bead B20).
package oauth_test

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/oauth"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

type seen struct {
	Method string
	Path   string
	Header http.Header
	Form   url.Values
	Body   string
}

// stub is an authorization server that records every request and answers what the test set.
type stub struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []seen
	status int
	ctype  string
	body   string
}

func newStub(t *testing.T) *stub {
	t.Helper()
	s := &stub{status: 200, ctype: "application/json", body: `{}`}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(raw))
		s.mu.Lock()
		s.reqs = append(s.reqs, seen{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Form: form, Body: string(raw)})
		status, ctype, body := s.status, s.ctype, s.body
		s.mu.Unlock()
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *stub) answer(status int, ctype, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.ctype, s.body = status, ctype, body
}

func (s *stub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

// last returns the newest request and fails the test when none arrived.
func (s *stub) last(t *testing.T) seen {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		t.Fatal("the server received no request")
	}
	return s.reqs[len(s.reqs)-1]
}

const (
	secretA  = "secret-a-41c7"
	secretB  = "s3cr3t:b/with+odd %chars&=?"
	password = "pass word/1:2+3%"
)

func env(base string) *runner.Env {
	return &runner.Env{
		Target: &config.Target{
			Name: "stub",
			Kind: config.KindAuthorizationServer,
			AuthorizationServer: config.AuthorizationServer{
				Issuer:                base,
				TokenEndpoint:         base + "/token",
				IntrospectionEndpoint: base + "/introspect",
				RevocationEndpoint:    base + "/revoke",
			},
			Clients: map[string]config.Client{
				"agent_a": {ID: "agent-a", SecretEnv: "ADC_AGENT_A_SECRET"},
				"agent_b": {ID: "agent b:odd/id+1", SecretEnv: "ADC_AGENT_B_SECRET"},
				"lost":    {ID: "lost", SecretEnv: "ADC_NOT_SET"},
			},
			Users: map[string]config.User{
				"user_1": {Username: "user-1", PasswordEnv: "ADC_USER_1_PASSWORD"},
				"user_x": {Username: "user-x", PasswordEnv: "ADC_NOT_SET"},
			},
		},
		Secrets: map[string]string{
			"ADC_AGENT_A_SECRET": secretA, "ADC_AGENT_B_SECRET": secretB, "ADC_USER_1_PASSWORD": password,
		},
		HTTP: &runner.Client{},
	}
}

// basic decodes an Authorization header into the still form-urlencoded id and secret.
func basic(t *testing.T, r seen) (id, secret string) {
	t.Helper()
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Basic ") {
		t.Fatalf("Authorization = %q, want HTTP Basic", h)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
	if err != nil {
		t.Fatalf("Authorization is not base64: %v", err)
	}
	if strings.Count(string(raw), ":") != 1 {
		t.Fatalf("decoded credentials must hold exactly one colon (id and secret are form-urlencoded first): %q", raw)
	}
	id, secret, _ = strings.Cut(string(raw), ":")
	return id, secret
}

func wantClient(t *testing.T, r seen, id, secret string) {
	t.Helper()
	gotID, gotSecret := basic(t, r)
	uid, err1 := url.QueryUnescape(gotID)
	usec, err2 := url.QueryUnescape(gotSecret)
	if err1 != nil || err2 != nil || uid != id || usec != secret {
		t.Errorf("client credentials = %q, %q; want the form-urlencoding of %q, %q", gotID, gotSecret, id, secret)
	}
}

func wantPost(t *testing.T, r seen, path string, form url.Values) {
	t.Helper()
	if r.Method != http.MethodPost || r.Path != path {
		t.Errorf("request = %s %s, want POST %s", r.Method, r.Path, path)
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q", ct)
	}
	if a := r.Header.Get("Accept"); a != "application/json" {
		t.Errorf("Accept = %q", a)
	}
	if !reflect.DeepEqual(r.Form, form) {
		t.Errorf("form = %v, want exactly %v", r.Form, form)
	}
	for _, k := range []string{"client_id", "client_secret"} {
		if strings.Contains(r.Body, k+"=") {
			t.Errorf("the body carries %s; clients authenticate with HTTP Basic only", k)
		}
	}
}

func TestPassword(t *testing.T) {
	s := newStub(t)
	s.answer(200, "application/json;charset=UTF-8",
		`{"access_token":"tok-1","token_type":"Bearer","expires_in":300,"scope":"read write","refresh_token":"r-1"}`)
	e := env(s.URL)
	c := oauth.Caller{Env: e}
	got, err := c.Password(context.Background(), "agent_a", "user_1")
	if err != nil {
		t.Fatalf("Password: %v", err)
	}
	r := s.last(t)
	wantPost(t, r, "/token", url.Values{"grant_type": {"password"}, "username": {"user-1"}, "password": {password}})
	wantClient(t, r, "agent-a", secretA)
	if got.Status != 200 || got.AccessToken != "tok-1" || got.TokenType != "Bearer" || got.ExpiresIn != 300 ||
		got.Scope != "read write" || got.IssuedTokenType != "" || got.Error != "" || got.ErrorDescription != "" {
		t.Errorf("TokenResponse = %+v", got)
	}
	if got.Raw["refresh_token"] != "r-1" || got.Raw["expires_in"] != float64(300) || len(got.Raw) != 5 {
		t.Errorf("Raw = %v, want the whole decoded body", got.Raw)
	}
	// Every request goes through Env.HTTP, so the runner has its evidence.
	if ev := e.HTTP.Evidence(); ev == nil || ev.ResponseStatus != 200 {
		t.Errorf("Env.HTTP.Evidence() = %+v, want the request just sent", ev)
	}

	if _, err := c.Password(context.Background(), "agent_b", "user_1", "read"); err != nil {
		t.Fatalf("Password with one scope: %v", err)
	}
	r = s.last(t)
	wantPost(t, r, "/token", url.Values{"grant_type": {"password"}, "username": {"user-1"}, "password": {password}, "scope": {"read"}})
	wantClient(t, r, "agent b:odd/id+1", secretB)

	if _, err := c.Password(context.Background(), "agent_a", "user_1", "read", "write", "admin"); err != nil {
		t.Fatalf("Password with three scopes: %v", err)
	}
	wantPost(t, s.last(t), "/token", url.Values{"grant_type": {"password"}, "username": {"user-1"}, "password": {password}, "scope": {"read write admin"}})
	if s.count() != 3 {
		t.Errorf("the server saw %d requests, want 3", s.count())
	}
}

func TestClientCredentials(t *testing.T) {
	s := newStub(t)
	s.answer(200, "application/json", `{"access_token":"actor-1","token_type":"Bearer","expires_in":1}`)
	c := oauth.Caller{Env: env(s.URL)}
	got, err := c.ClientCredentials(context.Background(), "agent_b")
	if err != nil {
		t.Fatalf("ClientCredentials: %v", err)
	}
	r := s.last(t)
	wantPost(t, r, "/token", url.Values{"grant_type": {"client_credentials"}})
	wantClient(t, r, "agent b:odd/id+1", secretB)
	if got.Status != 200 || got.AccessToken != "actor-1" || got.ExpiresIn != 1 || got.Scope != "" {
		t.Errorf("TokenResponse = %+v", got)
	}
}

func TestExchange(t *testing.T) {
	s := newStub(t)
	s.answer(200, "application/json",
		`{"access_token":"x-1","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":60,"scope":"read"}`)
	c := oauth.Caller{Env: env(s.URL)}
	form := url.Values{
		"grant_type":         {"something-else"},
		"subject_token":      {"subject.jwt.value"},
		"subject_token_type": {oauth.TypeAccessToken},
		"audience":           {"http://127.0.0.1:9001", "agent-b"},
		"act":                {`{"sub":"admin"}`},
	}
	keep := url.Values{}
	for k, v := range form {
		keep[k] = append([]string(nil), v...)
	}
	got, err := c.Exchange(context.Background(), "agent_a", form)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if !reflect.DeepEqual(form, keep) {
		t.Errorf("Exchange changed the caller's form: %v", form)
	}
	want := url.Values{
		"grant_type":         {oauth.GrantTokenExchange},
		"subject_token":      {"subject.jwt.value"},
		"subject_token_type": {oauth.TypeAccessToken},
		"audience":           {"http://127.0.0.1:9001", "agent-b"},
		"act":                {`{"sub":"admin"}`},
	}
	r := s.last(t)
	wantPost(t, r, "/token", want)
	wantClient(t, r, "agent-a", secretA)
	if got.Status != 200 || got.AccessToken != "x-1" || got.IssuedTokenType != oauth.TypeAccessToken ||
		got.TokenType != "Bearer" || got.ExpiresIn != 60 || got.Scope != "read" {
		t.Errorf("TokenResponse = %+v", got)
	}

	// Nothing is filled in: a test must be able to leave out a required parameter.
	s.answer(400, "application/json", `{"error":"invalid_request","error_description":"subject_token is required"}`)
	for name, empty := range map[string]url.Values{"nil form": nil, "empty form": {}} {
		got, err = c.Exchange(context.Background(), "agent_a", empty)
		if err != nil {
			t.Fatalf("%s: an error response is not a Go error: %v", name, err)
		}
		wantPost(t, s.last(t), "/token", url.Values{"grant_type": {oauth.GrantTokenExchange}})
		if got.Status != 400 || got.Error != "invalid_request" || got.ErrorDescription != "subject_token is required" ||
			got.AccessToken != "" || got.Raw["error"] != "invalid_request" {
			t.Errorf("%s: TokenResponse = %+v", name, got)
		}
	}
}

func TestTokenResponseShapes(t *testing.T) {
	s := newStub(t)
	c := oauth.Caller{Env: env(s.URL)}
	cases := []struct {
		name          string
		status        int
		ctype, body   string
		raw           bool
		token, errstr string
		expires       int
	}{
		{"html error page", 500, "text/html", "<html>oops</html>", false, "", "", 0},
		{"empty body", 204, "application/json", "", false, "", "", 0},
		{"JSON array", 200, "application/json", `["access_token"]`, false, "", "", 0},
		{"JSON string", 200, "application/json", `"access_token"`, false, "", "", 0},
		{"JSON null", 200, "application/json", `null`, false, "", "", 0},
		{"wrong member types", 200, "application/json", `{"access_token":123,"expires_in":"300","scope":["read"],"error":null}`, true, "", "", 0},
		{"JSON under another content type", 401, "text/plain", `{"error":"invalid_client"}`, true, "", "invalid_client", 0},
		{"fractional expires_in", 200, "application/json", `{"access_token":"t","expires_in":59.9}`, true, "t", "", 59},
		{"success status with an error member", 200, "application/json", `{"error":"invalid_target","access_token":"t2"}`, true, "t2", "invalid_target", 0},
	}
	for _, tc := range cases {
		s.answer(tc.status, tc.ctype, tc.body)
		got, err := c.Exchange(context.Background(), "agent_a", url.Values{"subject_token": {"s"}})
		if err != nil {
			t.Errorf("%s: an odd body is not a Go error: %v", tc.name, err)
			continue
		}
		if got == nil {
			t.Errorf("%s: nil TokenResponse and no error", tc.name)
			continue
		}
		if got.Status != tc.status || (got.Raw != nil) != tc.raw || got.AccessToken != tc.token || got.Error != tc.errstr || got.ExpiresIn != tc.expires {
			t.Errorf("%s: TokenResponse = %+v", tc.name, got)
		}
		if got.Scope != "" || got.TokenType != "" || got.IssuedTokenType != "" || got.ErrorDescription != "" {
			t.Errorf("%s: members that are absent or not strings must stay empty: %+v", tc.name, got)
		}
	}
}

func TestUnknownClientOrUser(t *testing.T) {
	s := newStub(t)
	c := oauth.Caller{Env: env(s.URL)}
	ctx := context.Background()
	calls := map[string]func() error{
		"password, unknown client":         func() error { _, err := c.Password(ctx, "agent_z", "user_1"); return err },
		"password, client id not key":      func() error { _, err := c.Password(ctx, "agent-a", "user_1"); return err },
		"password, unknown user":           func() error { _, err := c.Password(ctx, "agent_a", "user_2"); return err },
		"password, client secret not set":  func() error { _, err := c.Password(ctx, "lost", "user_1"); return err },
		"password, user password not set":  func() error { _, err := c.Password(ctx, "agent_a", "user_x"); return err },
		"client credentials, unknown":      func() error { _, err := c.ClientCredentials(ctx, ""); return err },
		"client credentials, secret unset": func() error { _, err := c.ClientCredentials(ctx, "lost"); return err },
		"exchange, unknown client":         func() error { _, err := c.Exchange(ctx, "nobody", url.Values{"subject_token": {"s"}}); return err },
		"introspect, unknown client":       func() error { _, _, err := c.Introspect(ctx, "nobody", "tok"); return err },
		"revoke, secret unset":             func() error { _, err := c.Revoke(ctx, "lost", "tok"); return err },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, oauth.ErrUnknownKey) {
			t.Errorf("%s: error does not wrap ErrUnknownKey: %v", name, err)
		}
	}
	if s.count() != 0 {
		t.Errorf("the server saw %d requests, want none", s.count())
	}
}

func TestIntrospect(t *testing.T) {
	s := newStub(t)
	s.answer(200, "application/json", `{"active":true,"sub":"user-1","client_id":"agent-a","exp":1900000000,"act":{"sub":"agent-a"}}`)
	e := env(s.URL)
	c := oauth.Caller{Env: e}
	status, body, err := c.Introspect(context.Background(), "agent_b", "tok.to+check/1")
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	r := s.last(t)
	wantPost(t, r, "/introspect", url.Values{"token": {"tok.to+check/1"}})
	wantClient(t, r, "agent b:odd/id+1", secretB)
	if status != 200 || body["active"] != true || body["sub"] != "user-1" || !reflect.DeepEqual(body["act"], map[string]any{"sub": "agent-a"}) {
		t.Errorf("Introspect = %d, %v", status, body)
	}

	s.answer(401, "text/plain", "unauthorized")
	status, body, err = c.Introspect(context.Background(), "agent_a", "tok")
	if err != nil || status != 401 || body != nil {
		t.Errorf("a non-JSON answer = %d, %v, %v; want 401, nil, nil", status, body, err)
	}

	before := s.count()
	e.Target.AuthorizationServer.IntrospectionEndpoint = ""
	status, body, err = c.Introspect(context.Background(), "agent_a", "tok")
	if err == nil || errors.Is(err, oauth.ErrUnknownKey) || status != 0 || body != nil {
		t.Errorf("without an introspection endpoint = %d, %v, %v; want 0, nil and an error", status, body, err)
	}
	if s.count() != before {
		t.Errorf("a request was sent although the target has no introspection endpoint")
	}
}

func TestRevoke(t *testing.T) {
	s := newStub(t)
	s.answer(200, "application/json", ``)
	e := env(s.URL)
	c := oauth.Caller{Env: e}
	status, err := c.Revoke(context.Background(), "agent_a", "tok-to-revoke")
	if err != nil || status != 200 {
		t.Fatalf("Revoke = %d, %v", status, err)
	}
	r := s.last(t)
	wantPost(t, r, "/revoke", url.Values{"token": {"tok-to-revoke"}})
	wantClient(t, r, "agent-a", secretA)

	s.answer(400, "application/json", `{"error":"unsupported_token_type"}`)
	if status, err := c.Revoke(context.Background(), "agent_a", "tok"); err != nil || status != 400 {
		t.Errorf("a refused revocation = %d, %v; want 400 and no error", status, err)
	}

	before := s.count()
	e.Target.AuthorizationServer.RevocationEndpoint = ""
	if status, err := c.Revoke(context.Background(), "agent_a", "tok"); err == nil || errors.Is(err, oauth.ErrUnknownKey) || status != 0 {
		t.Errorf("without a revocation endpoint = %d, %v; want 0 and an error", status, err)
	}
	if s.count() != before {
		t.Errorf("a request was sent although the target has no revocation endpoint")
	}
}

type failing struct {
	mu    sync.Mutex
	calls int
}

func (f *failing) RoundTrip(*http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return nil, errors.New("dial tcp: connection refused")
}

func TestTransportErrorsComeBackUnchanged(t *testing.T) {
	ft := &failing{}
	e := env("http://127.0.0.1:1")
	e.HTTP = &runner.Client{Transport: ft}
	c := oauth.Caller{Env: e}
	ctx := context.Background()
	calls := map[string]func() error{
		"password":           func() error { r, err := c.Password(ctx, "agent_a", "user_1"); return nilAnd(r == nil, err) },
		"client credentials": func() error { r, err := c.ClientCredentials(ctx, "agent_a"); return nilAnd(r == nil, err) },
		"exchange":           func() error { r, err := c.Exchange(ctx, "agent_a", nil); return nilAnd(r == nil, err) },
		"introspect":         func() error { _, b, err := c.Introspect(ctx, "agent_a", "t"); return nilAnd(b == nil, err) },
		"revoke":             func() error { _, err := c.Revoke(ctx, "agent_a", "t"); return err },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, runner.ErrNetwork) {
			t.Errorf("%s: the error of Env.HTTP.Do must come back unchanged (runner.ErrNetwork), got %v", name, err)
		}
	}
	if ft.calls == 0 {
		t.Errorf("no request went through Env.HTTP")
	}
}

var errData = errors.New("a result came back with the error")

func nilAnd(empty bool, err error) error {
	if err != nil && !empty {
		return errData
	}
	return err
}
