// Package oauth is the suite's client for the token, introspection and revocation endpoints.
package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

var (
	errNoIntrospection = errors.New("oauth: the target file has no introspection endpoint")
	errNoRevocation    = errors.New("oauth: the target file has no revocation endpoint")
)

// Protocol identifiers.
const (
	GrantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	GrantPassword          = "password"
	GrantClientCredentials = "client_credentials"
	TypeAccessToken        = "urn:ietf:params:oauth:token-type:access_token"
	TypeJWT                = "urn:ietf:params:oauth:token-type:jwt"
)

// ErrUnknownKey is wrapped by the error for a client or user key the target file does not have.
var ErrUnknownKey = errors.New("oauth: no such client or user in the target file")

// TokenResponse is a token endpoint answer, success or error.
type TokenResponse struct {
	Status           int
	AccessToken      string
	IssuedTokenType  string
	TokenType        string
	Scope            string
	ExpiresIn        int
	Error            string
	ErrorDescription string
	Raw              map[string]any // the decoded body; nil when it is not a JSON object
}

// Caller sends requests for one test.
type Caller struct {
	Env *runner.Env
}

// Password runs the resource owner password grant for a user through a client.
func (c Caller) Password(ctx context.Context, client, user string, scope ...string) (*TokenResponse, error) {
	cred, err := c.client(client)
	if err != nil {
		return nil, err
	}
	username, password, err := c.user(user)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {GrantPassword}, "username": {username}, "password": {password}}
	if len(scope) > 0 {
		form.Set("scope", strings.Join(scope, " "))
	}
	return c.token(ctx, cred, form)
}

// ClientCredentials runs the client credentials grant.
func (c Caller) ClientCredentials(ctx context.Context, client string) (*TokenResponse, error) {
	cred, err := c.client(client)
	if err != nil {
		return nil, err
	}
	return c.token(ctx, cred, url.Values{"grant_type": {GrantClientCredentials}})
}

// Exchange sends a token exchange with exactly the given parameters plus grant_type.
func (c Caller) Exchange(ctx context.Context, client string, form url.Values) (*TokenResponse, error) {
	cred, err := c.client(client)
	if err != nil {
		return nil, err
	}
	// A shallow copy is enough: only the grant_type entry is replaced, no value slice is written.
	sent := make(url.Values, len(form)+1)
	for name, values := range form {
		sent[name] = values
	}
	sent.Set("grant_type", GrantTokenExchange)
	return c.token(ctx, cred, sent)
}

// Introspect calls the introspection endpoint (RFC 7662).
func (c Caller) Introspect(ctx context.Context, client, token string) (status int, body map[string]any, err error) {
	cred, err := c.client(client)
	if err != nil {
		return 0, nil, err
	}
	endpoint := c.Env.Target.AuthorizationServer.IntrospectionEndpoint
	if endpoint == "" {
		return 0, nil, errNoIntrospection
	}
	res, err := c.post(ctx, endpoint, cred, url.Values{"token": {token}})
	if err != nil {
		return 0, nil, err
	}
	return res.Status, object(res.Body), nil
}

// Revoke calls the revocation endpoint (RFC 7009).
func (c Caller) Revoke(ctx context.Context, client, token string) (status int, err error) {
	cred, err := c.client(client)
	if err != nil {
		return 0, err
	}
	endpoint := c.Env.Target.AuthorizationServer.RevocationEndpoint
	if endpoint == "" {
		return 0, errNoRevocation
	}
	res, err := c.post(ctx, endpoint, cred, url.Values{"token": {token}})
	if err != nil {
		return 0, err
	}
	return res.Status, nil
}

// credentials is a client's id and secret, ready for HTTP Basic.
type credentials struct {
	id, secret string
}

// client looks up a client key of the target file and its secret.
func (c Caller) client(key string) (credentials, error) {
	entry, ok := c.Env.Target.Clients[key]
	if !ok {
		return credentials{}, fmt.Errorf("%w: client %q", ErrUnknownKey, key)
	}
	secret := c.Env.Secrets[entry.SecretEnv]
	if secret == "" {
		return credentials{}, fmt.Errorf("%w: client %q has no secret", ErrUnknownKey, key)
	}
	return credentials{id: entry.ID, secret: secret}, nil
}

// user looks up a user key of the target file and its password.
func (c Caller) user(key string) (username, password string, err error) {
	entry, ok := c.Env.Target.Users[key]
	if !ok {
		return "", "", fmt.Errorf("%w: user %q", ErrUnknownKey, key)
	}
	password = c.Env.Secrets[entry.PasswordEnv]
	if password == "" {
		return "", "", fmt.Errorf("%w: user %q has no password", ErrUnknownKey, key)
	}
	return entry.Username, password, nil
}

// post sends one authenticated form request through the runner's client.
func (c Caller) post(ctx context.Context, endpoint string, cred credentials, form url.Values) (*runner.Response, error) {
	// A strings.Reader gives the request a GetBody, which the retry needs.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("oauth: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// RFC 6749 section 2.3.1: both parts are form-urlencoded before the Basic encoding.
	req.SetBasicAuth(url.QueryEscape(cred.id), url.QueryEscape(cred.secret))
	return c.Env.HTTP.Do(req)
}

// token posts form to the token endpoint and reads the answer, whatever its status.
func (c Caller) token(ctx context.Context, cred credentials, form url.Values) (*TokenResponse, error) {
	res, err := c.post(ctx, c.Env.Target.AuthorizationServer.TokenEndpoint, cred, form)
	if err != nil {
		return nil, err
	}
	raw := object(res.Body)
	text := func(name string) string {
		s, _ := raw[name].(string)
		return s
	}
	expires, _ := raw["expires_in"].(float64)
	return &TokenResponse{
		Status:           res.Status,
		AccessToken:      text("access_token"),
		IssuedTokenType:  text("issued_token_type"),
		TokenType:        text("token_type"),
		Scope:            text("scope"),
		ExpiresIn:        truncate(expires),
		Error:            text("error"),
		ErrorDescription: text("error_description"),
		Raw:              raw,
	}, nil
}

// object decodes body when it is a JSON object, and returns nil for anything else.
func object(body []byte) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil
	}
	return m
}

// truncate drops the fraction of f, saturating where an int cannot hold the value.
func truncate(f float64) int {
	switch {
	case f >= math.MaxInt:
		return math.MaxInt
	case f <= math.MinInt:
		return math.MinInt
	}
	return int(f)
}
