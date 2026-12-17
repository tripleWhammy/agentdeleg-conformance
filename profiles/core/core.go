// Package core implements the core profile: CORE-01 to CORE-09.
package core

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

// Roles of the target file (shared.md section 6) and the fixed values the tests send.
const (
	agent = "agent_a"
	user  = "user_1"
	rsA   = "rs_a"

	invalidRequest = "invalid_request"
	invalidTarget  = "invalid_target"

	unknownAudience  = "https://unknown.adc.invalid/rs"
	relativeResource = "not-an-absolute-uri"
)

var errNotJWT = errors.New("issued token is not a JWT")

// Tests returns one test per catalogue entry of the profile, in catalogue order.
func Tests() []runner.Test {
	return []runner.Test{
		{ID: "CORE-01", Run: requiredMembers},
		{ID: "CORE-02", Run: missingSubjectToken},
		{ID: "CORE-03", Run: missingSubjectTokenType},
		{ID: "CORE-04", Run: actorTokenWithoutType},
		{ID: "CORE-05", Run: actorTypeWithoutToken},
		{ID: "CORE-06", Run: scopeStated},
		{ID: "CORE-07", Run: unknownTarget},
		{ID: "CORE-08", Run: malformedResource},
		{ID: "CORE-09", Run: audienceRestricted},
	}
}

// requiredMembers is CORE-01.
func requiredMembers(ctx context.Context, env *runner.Env) runner.Verdict {
	c := oauth.Caller{Env: env}
	form, err := subjectForm(ctx, c)
	if err != nil {
		return failed(err)
	}
	res, err := c.Exchange(ctx, agent, form)
	if err != nil {
		return failed(err)
	}
	if res.Status != http.StatusOK {
		return runner.Verdict{Observed: outcome(res)}
	}
	var missing []string
	for _, m := range []struct{ name, value string }{
		{"access_token", res.AccessToken},
		{"issued_token_type", res.IssuedTokenType},
		{"token_type", res.TokenType},
	} {
		if m.value == "" {
			missing = append(missing, m.name)
		}
	}
	if len(missing) > 0 {
		return runner.Verdict{Observed: "200 without " + strings.Join(missing, ", ")}
	}
	return runner.Verdict{OK: true, Observed: "200 access_token, issued_token_type, token_type"}
}

// missingSubjectToken is CORE-02.
func missingSubjectToken(ctx context.Context, env *runner.Env) runner.Verdict {
	form := url.Values{"subject_token_type": {oauth.TypeAccessToken}}
	return rejected(ctx, oauth.Caller{Env: env}, form, invalidRequest)
}

// missingSubjectTokenType is CORE-03.
func missingSubjectTokenType(ctx context.Context, env *runner.Env) runner.Verdict {
	c := oauth.Caller{Env: env}
	form, err := subjectForm(ctx, c)
	if err != nil {
		return failed(err)
	}
	form.Del("subject_token_type")
	return rejected(ctx, c, form, invalidRequest)
}

// actorTokenWithoutType is CORE-04.
func actorTokenWithoutType(ctx context.Context, env *runner.Env) runner.Verdict {
	c := oauth.Caller{Env: env}
	form, err := subjectForm(ctx, c)
	if err != nil {
		return failed(err)
	}
	actor, err := c.ClientCredentials(ctx, agent)
	token, err := setUp("actor token", actor, err)
	if err != nil {
		return failed(err)
	}
	form.Set("actor_token", token)
	return rejected(ctx, c, form, invalidRequest)
}

// actorTypeWithoutToken is CORE-05: any refusal will do.
func actorTypeWithoutToken(ctx context.Context, env *runner.Env) runner.Verdict {
	c := oauth.Caller{Env: env}
	form, err := subjectForm(ctx, c)
	if err != nil {
		return failed(err)
	}
	form.Set("actor_token_type", oauth.TypeAccessToken)
	res, err := c.Exchange(ctx, agent, form)
	if err != nil {
		return failed(err)
	}
	return runner.Verdict{OK: res.Status >= 400 && res.Status <= 499, Observed: outcome(res)}
}

// scopeStated is CORE-06.
func scopeStated(ctx context.Context, env *runner.Env) runner.Verdict {
	c := oauth.Caller{Env: env}
	form, err := subjectForm(ctx, c)
	if err != nil {
		return failed(err)
	}
	res, err := c.Exchange(ctx, agent, form)
	if err != nil {
		return failed(err)
	}
	if res.Status != http.StatusOK {
		return failed(setUpError("exchange", res))
	}
	if res.Scope == "" {
		return runner.Verdict{Observed: "200 without scope"}
	}
	return runner.Verdict{OK: true, Observed: "200 with scope"}
}

// unknownTarget is CORE-07.
func unknownTarget(ctx context.Context, env *runner.Env) runner.Verdict {
	c := oauth.Caller{Env: env}
	form, err := subjectForm(ctx, c)
	if err != nil {
		return failed(err)
	}
	form.Set("audience", unknownAudience)
	return rejected(ctx, c, form, invalidTarget)
}

// malformedResource is CORE-08. It stops at the first resource that is not rejected, so that
// Observed and the evidence both describe that request.
func malformedResource(ctx context.Context, env *runner.Env) runner.Verdict {
	c := oauth.Caller{Env: env}
	form, err := subjectForm(ctx, c)
	if err != nil {
		return failed(err)
	}
	var v runner.Verdict
	for _, r := range []struct{ name, value string }{
		{"relative resource", relativeResource},
		{"resource with a fragment", env.Target.ResourceServers[rsA].Audience + "#fragment"},
	} {
		form.Set("resource", r.value)
		v = rejected(ctx, c, form, invalidTarget)
		if v.Err != nil {
			return v
		}
		if !v.OK {
			v.Observed += " for the " + r.name
			return v
		}
	}
	v.Observed += " for both resources"
	return v
}

// audienceRestricted is CORE-09.
func audienceRestricted(ctx context.Context, env *runner.Env) runner.Verdict {
	c := oauth.Caller{Env: env}
	form, err := subjectForm(ctx, c)
	if err != nil {
		return failed(err)
	}
	audience := env.Target.ResourceServers[rsA].Audience
	if env.Target.Capabilities.ResourceParam {
		form.Set("resource", audience)
	} else {
		form.Set("audience", audience)
	}
	res, err := c.Exchange(ctx, agent, form)
	token, err := setUp("exchange", res, err)
	if err != nil {
		return failed(err)
	}
	_, claims, err := jwtutil.Parse(token)
	if err != nil {
		return failed(errNotJWT)
	}
	if !onlyAudience(claims["aud"], audience) {
		return runner.Verdict{Observed: "200 aud is not rs_a alone"}
	}
	return runner.Verdict{OK: true, Observed: "200 aud is rs_a alone"}
}

// onlyAudience reports whether the aud claim is want, as a string or as an array holding only it.
func onlyAudience(aud any, want string) bool {
	if list, ok := aud.([]any); ok {
		if len(list) != 1 {
			return false
		}
		aud = list[0]
	}
	s, ok := aud.(string)
	return ok && s == want
}

// subjectForm fetches a fresh S and returns the parameters that send it.
func subjectForm(ctx context.Context, c oauth.Caller) (url.Values, error) {
	res, err := c.Password(ctx, agent, user)
	token, err := setUp("subject token", res, err)
	if err != nil {
		return nil, err
	}
	return url.Values{"subject_token": {token}, "subject_token_type": {oauth.TypeAccessToken}}, nil
}

// setUp returns the access token of a set-up step; err is what the oauth call returned.
func setUp(step string, res *oauth.TokenResponse, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if res.Status != http.StatusOK || res.AccessToken == "" {
		return "", setUpError(step, res)
	}
	return res.AccessToken, nil
}

func setUpError(step string, res *oauth.TokenResponse) error {
	return fmt.Errorf("set-up: %s: %s", step, outcome(res))
}

// rejected judges an exchange that must be answered with 400 and the given error code.
func rejected(ctx context.Context, c oauth.Caller, form url.Values, code string) runner.Verdict {
	res, err := c.Exchange(ctx, agent, form)
	if err != nil {
		return failed(err)
	}
	return runner.Verdict{OK: res.Status == http.StatusBadRequest && res.Error == code, Observed: outcome(res)}
}

func failed(err error) runner.Verdict {
	return runner.Verdict{Observed: "not judged", Err: err}
}

// outcome is the status of an answer and its error code. The code is the target's text, so it is
// repeated only when it looks like a code: a target that echoes a token or a secret there must
// not get it into the results.
func outcome(res *oauth.TokenResponse) string {
	s := fmt.Sprintf("%d", res.Status)
	switch {
	case res.Error == "":
		return s
	case !isCode(res.Error):
		return s + " unrecognised error code"
	}
	return s + " " + res.Error
}

// maxCodeBytes is longer than any registered OAuth error code.
const maxCodeBytes = 40

func isCode(s string) bool {
	return len(s) <= maxCodeBytes && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz_") == ""
}
