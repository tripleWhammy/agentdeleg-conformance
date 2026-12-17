package adversarial

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/oauth"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

// errNotJWT is the Err of a test that needs the claims of an issued token that is not a JWT.
var errNotJWT = errors.New("issued token is not a JWT")

// session holds what one test run uses: its context, its environment and its caller.
type session struct {
	ctx context.Context
	env *runner.Env
	c   oauth.Caller
}

func newSession(ctx context.Context, env *runner.Env) *session {
	return &session{ctx: ctx, env: env, c: oauth.Caller{Env: env}}
}

// clientID is the id of a client key of the target file.
func (s *session) clientID(key string) string { return s.env.Target.Clients[key].ID }

// audience is the audience of a resource server key of the target file.
func (s *session) audience(key string) string { return s.env.Target.ResourceServers[key].Audience }

// subject is S(client): the set-up password grant of user_1 through client.
func (s *session) subject(client string) (string, error) {
	r, err := s.c.Password(s.ctx, client, "user_1")
	return accessToken("subject token for "+client, r, err)
}

// actor is A(client): the set-up client-credentials grant of client.
func (s *session) actor(client string) (string, error) {
	r, err := s.c.ClientCredentials(s.ctx, client)
	return accessToken("actor token for "+client, r, err)
}

// exchange is a set-up token exchange: it must give 200 and an access_token.
func (s *session) exchange(step, client string, form url.Values) (string, error) {
	r, err := s.c.Exchange(s.ctx, client, form)
	return accessToken(step, r, err)
}

// target adds target=value: resource when the target takes it, otherwise audience.
func (s *session) target(form url.Values, value string) url.Values {
	if s.env.Target.Capabilities.ResourceParam {
		form.Set("resource", value)
	} else {
		form.Set("audience", value)
	}
	return form
}

// resource sends GET <rs_b url>/resource with token as the bearer token.
func (s *session) resource(token string) (*runner.Response, error) {
	u := strings.TrimSuffix(s.env.Target.ResourceServers["rs_b"].URL, "/") + "/resource"
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("build resource request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	return s.env.HTTP.Do(req)
}

// accessToken reads the access_token of a set-up step, or says why the step failed. An error from
// the caller is passed on unchanged.
func accessToken(step string, r *oauth.TokenResponse, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if r.Status != http.StatusOK {
		return "", fmt.Errorf("set-up: %s: %s", step, describe(r))
	}
	if r.AccessToken == "" {
		return "", fmt.Errorf("set-up: %s: %d no access_token", step, r.Status)
	}
	return r.AccessToken, nil
}

// subjectForm is {subject token}: subject_token with the access token type.
func subjectForm(token string) url.Values {
	return url.Values{"subject_token": {token}, "subject_token_type": {oauth.TypeAccessToken}}
}

// withActor adds {actor token}: actor_token with the access token type.
func withActor(form url.Values, token string) url.Values {
	form.Set("actor_token", token)
	form.Set("actor_token_type", oauth.TypeAccessToken)
	return form
}

// refused reports whether status is a client error.
func refused(status int) bool { return status >= 400 && status <= 499 }

// is reports whether r is the given status with the given error code.
func is(r *oauth.TokenResponse, status int, code string) bool {
	return r.Status == status && r.Error == code
}

// describe is the status of a token response and its error code, if any.
func describe(r *oauth.TokenResponse) string { return statusText(r.Status, r.Error) }

func statusText(status int, code string) string {
	if code == "" {
		return strconv.Itoa(status)
	}
	return strconv.Itoa(status) + " " + code
}

// responseCode is the error code of a resource server answer: the JSON member error, else the
// error parameter of a Bearer challenge, else "".
func responseCode(res *runner.Response) string {
	var body map[string]any
	if json.Unmarshal(res.Body, &body) == nil {
		if code, ok := body["error"].(string); ok && code != "" {
			return code
		}
	}
	_, params, ok := strings.Cut(res.Header.Get("WWW-Authenticate"), "error=\"")
	if !ok {
		return ""
	}
	code, _, _ := strings.Cut(params, "\"")
	return code
}

// claimsOf parses an issued token without verifying it.
func claimsOf(token string) (jwtutil.Claims, error) {
	_, claims, err := jwtutil.Parse(token)
	if err != nil {
		return nil, errNotJWT
	}
	return claims, nil
}

// wait sleeps for d, or returns ctx.Err() when ctx ends first.
func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// errored is the verdict of a test that could not be judged.
func errored(err error) runner.Verdict { return runner.Verdict{Err: err} }
