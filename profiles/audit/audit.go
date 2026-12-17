// Package audit implements the audit profile: AUD-01 to AUD-03.
package audit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/oauth"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

// Client and user keys of the target file; every request of the profile is by agent_a.
const (
	agentA = "agent_a"
	user   = "user_1"
)

const maxShownBytes = 128 // longest error code repeated in a set-up error

var errNotJWT = errors.New("issued token is not a JWT")

// Tests returns one test per catalogue entry of the profile, in catalogue order.
func Tests() []runner.Test {
	return []runner.Test{
		test("AUD-01", introspectExchanged),
		test("AUD-02", introspectionShowsAct),
		test("AUD-03", auditClaims),
	}
}

// session is the state of one test run.
type session struct {
	env    *runner.Env
	caller oauth.Caller
	issued []string // every access token received, which no output may repeat
}

// test wraps a row of the contract as a runner.Test.
func test(id string, row func(context.Context, *session) (runner.Verdict, error)) runner.Test {
	return runner.Test{ID: id, Run: func(ctx context.Context, env *runner.Env) runner.Verdict {
		v, err := row(ctx, &session{env: env, caller: oauth.Caller{Env: env}})
		if err != nil {
			return runner.Verdict{Err: err}
		}
		return v
	}}
}

// introspectExchanged is AUD-01.
func introspectExchanged(ctx context.Context, s *session) (runner.Verdict, error) {
	subject, err := s.subject(ctx)
	if err != nil {
		return runner.Verdict{}, err
	}
	token, err := s.exchange(ctx, subjectForm(subject))
	if err != nil {
		return runner.Verdict{}, err
	}
	status, body, err := s.caller.Introspect(ctx, agentA, token)
	if err != nil {
		return runner.Verdict{}, err
	}
	if v, active := activeToken(status, body); !active {
		return v, nil
	}
	if missing := absent(body, "sub", "client_id", "exp", "jti"); len(missing) > 0 {
		return runner.Verdict{Observed: "200 active=true missing " + strings.Join(missing, ", ")}, nil
	}
	return runner.Verdict{OK: true, Observed: "200 active=true with sub, client_id, exp, jti"}, nil
}

// introspectionShowsAct is AUD-02.
func introspectionShowsAct(ctx context.Context, s *session) (runner.Verdict, error) {
	delegated, err := s.delegated(ctx)
	if err != nil {
		return runner.Verdict{}, err
	}
	status, body, err := s.caller.Introspect(ctx, agentA, delegated)
	if err != nil {
		return runner.Verdict{}, err
	}
	if v, active := activeToken(status, body); !active {
		return v, nil
	}
	if _, ok := body["act"].(map[string]any); !ok {
		return runner.Verdict{Observed: "200 active=true without an act object"}, nil
	}
	return runner.Verdict{OK: true, Observed: "200 active=true with act"}, nil
}

// auditClaims is AUD-03. It judges the delegated token itself, so the evidence is that of the
// exchange that issued it.
func auditClaims(ctx context.Context, s *session) (runner.Verdict, error) {
	delegated, err := s.delegated(ctx)
	if err != nil {
		return runner.Verdict{}, err
	}
	_, claims, err := jwtutil.Parse(delegated)
	if err != nil {
		return runner.Verdict{}, errNotJWT
	}
	if missing := absent(claims, "sub", "act", "client_id", "jti", "exp"); len(missing) > 0 {
		return runner.Verdict{Observed: "missing " + strings.Join(missing, ", ")}, nil
	}
	return runner.Verdict{OK: true, Observed: "all five present"}, nil
}

// activeToken reports whether an introspection answer is a 200 that calls the token active, and
// gives the verdict for one that does not.
func activeToken(status int, body map[string]any) (runner.Verdict, bool) {
	if status != http.StatusOK {
		return runner.Verdict{Observed: fmt.Sprintf("%d", status)}, false
	}
	if body["active"] != true {
		return runner.Verdict{Observed: "200 not active=true"}, false
	}
	return runner.Verdict{}, true
}

// absent returns the names that object lacks or holds as null, in the order given.
func absent(object map[string]any, names ...string) []string {
	var missing []string
	for _, name := range names {
		if object[name] == nil {
			missing = append(missing, name)
		}
	}
	return missing
}

// subject is S: the subject token of user_1 through agent_a.
func (s *session) subject(ctx context.Context) (string, error) {
	res, err := s.caller.Password(ctx, agentA, user)
	if err != nil {
		return "", err
	}
	return s.setup("password grant", res)
}

// delegated is D: agent_a exchanges S with its own actor token.
func (s *session) delegated(ctx context.Context) (string, error) {
	subject, err := s.subject(ctx)
	if err != nil {
		return "", err
	}
	res, err := s.caller.ClientCredentials(ctx, agentA)
	if err != nil {
		return "", err
	}
	actor, err := s.setup("client credentials grant", res)
	if err != nil {
		return "", err
	}
	form := subjectForm(subject)
	form.Set("actor_token", actor)
	form.Set("actor_token_type", oauth.TypeAccessToken)
	return s.exchange(ctx, form)
}

// exchange is a token exchange by agent_a that a test needs as set-up.
func (s *session) exchange(ctx context.Context, form url.Values) (string, error) {
	res, err := s.caller.Exchange(ctx, agentA, form)
	if err != nil {
		return "", err
	}
	return s.setup("exchange", res)
}

// setup returns the access token of a set-up response, which must be a 200 that has one.
func (s *session) setup(step string, res *oauth.TokenResponse) (string, error) {
	if res.Status == http.StatusOK && res.AccessToken != "" {
		s.issued = append(s.issued, res.AccessToken)
		return res.AccessToken, nil
	}
	if res.Error == "" {
		return "", fmt.Errorf("set-up: %s: %d", step, res.Status)
	}
	return "", fmt.Errorf("set-up: %s: %d %s", step, res.Status, s.show(res.Error))
}

// show makes a value the target chose safe to repeat: a long one, or one that holds a token or a
// secret of this run, is withheld.
func (s *session) show(value string) string {
	if len(value) > maxShownBytes {
		return "(withheld)"
	}
	for _, token := range s.issued {
		if strings.Contains(value, token) {
			return "(withheld)"
		}
	}
	for _, secret := range s.env.Secrets {
		if secret != "" && strings.Contains(value, secret) {
			return "(withheld)"
		}
	}
	return value
}

func subjectForm(subject string) url.Values {
	return url.Values{"subject_token": {subject}, "subject_token_type": {oauth.TypeAccessToken}}
}
