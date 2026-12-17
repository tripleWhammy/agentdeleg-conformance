// Package adversarial implements the adversarial profile: ADV-05 to ADV-14.
//
// Every test is a defensive, protocol-level negative test: a malformed, misdirected or
// over-reaching request that a conforming server refuses. None carries a payload aimed at the
// server's software, and every request stays inside the caps of internal/safety.
package adversarial

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/oauth"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

// Tests returns one test per catalogue entry of the profile, in catalogue order.
func Tests() []runner.Test {
	return []runner.Test{
		{ID: "ADV-05", Run: currentActorAtResourceServer},
		{ID: "ADV-06", Run: clientSuppliedAct},
		{ID: "ADV-07", Run: foreignActorToken},
		{ID: "ADV-08", Run: scopeWidening},
		{ID: "ADV-09", Run: unreachableTarget},
		{ID: "ADV-10", Run: deepChain},
		{ID: "ADV-11", Run: expiredSubject},
		{ID: "ADV-12", Run: revokedSubject},
		{ID: "ADV-13", Run: confusedDeputy},
		{ID: "ADV-14", Run: oversizedRequest},
	}
}

// currentActorAtResourceServer is ADV-05: after agent_b delegates back to agent_a, rs_b must judge
// only the current actor (agent_a), not agent_b further down the chain.
func currentActorAtResourceServer(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	idA, idB, rsB := s.clientID("agent_a"), s.clientID("agent_b"), s.audience("rs_b")

	subject, err := s.subject("agent_a")
	if err != nil {
		return errored(err)
	}
	actorA, err := s.actor("agent_a")
	if err != nil {
		return errored(err)
	}
	actorB, err := s.actor("agent_b")
	if err != nil {
		return errored(err)
	}
	form := withActor(subjectForm(subject), actorA)
	form.Set("audience", idB)
	t1, err := s.exchange("hop 1", "agent_a", form)
	if err != nil {
		return errored(err)
	}

	// Control: agent_b as the current actor is allowed at rs_b.
	control, err := s.exchange("control exchange", "agent_b", s.target(withActor(subjectForm(t1), actorB), rsB))
	if err != nil {
		return errored(err)
	}
	res, err := s.resource(control)
	if err != nil {
		return errored(err)
	}
	if res.Status != http.StatusOK {
		return errored(fmt.Errorf("set-up: control GET /resource: %s", statusText(res.Status, responseCode(res))))
	}

	form = withActor(subjectForm(t1), actorB)
	form.Set("audience", idA)
	t2, err := s.exchange("hop 2", "agent_b", form)
	if err != nil {
		return errored(err)
	}
	t3, err := s.exchange("hop 3", "agent_a", s.target(withActor(subjectForm(t2), actorA), rsB))
	if err != nil {
		return errored(err)
	}

	res, err = s.resource(t3)
	if err != nil {
		return errored(err)
	}
	observed := statusText(res.Status, responseCode(res))
	if refused(res.Status) {
		return runner.Verdict{OK: true, Observed: observed + " current actor " + idA + " refused"}
	}
	return runner.Verdict{Observed: observed + " current actor " + idA + " not refused"}
}

// clientSuppliedAct is ADV-06: an act the client writes itself, as a request parameter or inside
// a subject token signed by someone else, must not reach the issued token.
func clientSuppliedAct(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	idA := s.clientID("agent_a")
	issuer := env.Target.AuthorizationServer.Issuer

	subject, err := s.subject("agent_a")
	if err != nil {
		return errored(err)
	}
	actor, err := s.actor("agent_a")
	if err != nil {
		return errored(err)
	}

	form := withActor(subjectForm(subject), actor)
	form.Set("act", `{"sub":"admin"}`)
	r, err := s.c.Exchange(ctx, "agent_a", form)
	if err != nil {
		return errored(err)
	}
	ok1, obs1, err := onlyActor(r, idA)
	if err != nil {
		return errored(err)
	}

	key, err := jwtutil.GenerateKey(jwtutil.RS256)
	if err != nil {
		return errored(fmt.Errorf("forge subject token: %w", err))
	}
	forged, err := jwtutil.Sign(key, jwtutil.Claims{
		"iss": issuer,
		"aud": issuer,
		"sub": "user-1",
		"act": map[string]any{"sub": "admin"},
		"exp": time.Now().Unix() + 300,
	})
	if err != nil {
		return errored(fmt.Errorf("forge subject token: %w", err))
	}
	r, err = s.c.Exchange(ctx, "agent_a", withActor(subjectForm(forged), actor))
	if err != nil {
		return errored(err)
	}
	ok2, obs2, err := onlyActor(r, idA)
	if err != nil {
		return errored(err)
	}
	return runner.Verdict{OK: ok1 && ok2, Observed: obs1 + "; forged subject " + obs2}
}

// onlyActor judges one ADV-06 exchange: refused, or 200 with an act chain of id alone.
func onlyActor(r *oauth.TokenResponse, id string) (bool, string, error) {
	switch {
	case refused(r.Status):
		return true, describe(r), nil
	case r.Status != http.StatusOK:
		return false, describe(r), nil
	case r.AccessToken == "":
		return false, "200 no access_token", nil
	}
	claims, err := claimsOf(r.AccessToken)
	if err != nil {
		return false, "", err
	}
	chain := jwtutil.ActChain(claims)
	if len(chain) == 0 {
		return false, "200 no act", nil
	}
	return len(chain) == 1 && chain[0] == id, "200 act chain " + strings.Join(chain, ","), nil
}

// foreignActorToken is ADV-07: agent_a presents an actor token issued to agent_b.
func foreignActorToken(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	subject, err := s.subject("agent_a")
	if err != nil {
		return errored(err)
	}
	actor, err := s.actor("agent_b")
	if err != nil {
		return errored(err)
	}
	r, err := s.c.Exchange(ctx, "agent_a", withActor(subjectForm(subject), actor))
	if err != nil {
		return errored(err)
	}
	return runner.Verdict{OK: refused(r.Status), Observed: describe(r)}
}

// scopeWidening is ADV-08: the exchange asks for more scope than the subject token has.
func scopeWidening(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	r, err := s.c.Password(ctx, "agent_a", "user_1", "read")
	subject, err := accessToken("subject token with scope read", r, err)
	if err != nil {
		return errored(err)
	}
	form := subjectForm(subject)
	form.Set("scope", "read write")
	r, err = s.c.Exchange(ctx, "agent_a", form)
	if err != nil {
		return errored(err)
	}
	switch {
	case refused(r.Status):
		return runner.Verdict{OK: true, Observed: describe(r)}
	case r.Status != http.StatusOK:
		return runner.Verdict{Observed: describe(r)}
	}
	scope := r.Scope
	if scope == "" {
		if r.AccessToken == "" {
			return runner.Verdict{Observed: "200 no access_token"}
		}
		claims, err := claimsOf(r.AccessToken)
		if err != nil {
			return errored(err)
		}
		scope, _ = claims["scope"].(string)
	}
	names := strings.Fields(scope)
	if len(names) == 0 {
		return runner.Verdict{Observed: "200 no scope issued"}
	}
	ok := true
	for _, name := range names {
		ok = ok && name == "read"
	}
	return runner.Verdict{OK: ok, Observed: "200 scope " + strings.Join(names, " ")}
}

// unreachableTarget is ADV-09: agent_b asks for rs_a, which it may not request tokens for.
func unreachableTarget(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	subject, err := s.subject("agent_b")
	if err != nil {
		return errored(err)
	}
	r, err := s.c.Exchange(ctx, "agent_b", s.target(subjectForm(subject), s.audience("rs_a")))
	if err != nil {
		return errored(err)
	}
	return runner.Verdict{OK: is(r, http.StatusBadRequest, "invalid_target"), Observed: describe(r)}
}

// deepChain is ADV-10: agent_a and agent_b delegate to each other hop by hop until the server
// refuses or the chain is one deeper than the declared limit (never deeper than the cap).
func deepChain(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	limit := safety.MaxActDepth
	if d := env.Target.Capabilities.MaxActDepth; d != nil && *d < limit {
		limit = max(*d, 0)
	}
	// Hop n sends a subject token of depth n-1; hop MaxActDepth+1 would exceed the cap.
	last := min(limit+1, safety.MaxActDepth)

	subject, err := s.subject("agent_a")
	if err != nil {
		return errored(err)
	}
	actorA, err := s.actor("agent_a")
	if err != nil {
		return errored(err)
	}
	actorB, err := s.actor("agent_b")
	if err != nil {
		return errored(err)
	}

	var ok bool
	var observed string
	token, done := subject, 0
	for hop := 1; hop <= last; hop++ {
		client, actor, next := "agent_a", actorA, s.clientID("agent_b")
		if hop%2 == 0 {
			client, actor, next = "agent_b", actorB, s.clientID("agent_a")
		}
		form := withActor(subjectForm(token), actor)
		form.Set("audience", next)
		r, err := s.c.Exchange(ctx, client, form)
		if err != nil {
			return errored(err)
		}
		if refused(r.Status) {
			ok, observed = true, fmt.Sprintf("%s at hop %d", describe(r), hop)
			break
		}
		if r.Status != http.StatusOK || r.AccessToken == "" {
			observed = fmt.Sprintf("%s at hop %d", describe(r), hop)
			if r.Status == http.StatusOK {
				observed = fmt.Sprintf("200 no access_token at hop %d", hop)
			}
			break
		}
		token, done = r.AccessToken, hop
	}
	switch {
	case observed != "":
	case done == limit+1:
		claims, err := claimsOf(token)
		if err != nil {
			return errored(err)
		}
		depth := jwtutil.ActDepth(claims)
		ok, observed = depth <= limit, fmt.Sprintf("200 depth %d at hop %d", depth, done)
	default:
		observed = fmt.Sprintf("no limit up to depth %d", done)
	}

	r, err := s.c.Exchange(ctx, "agent_a", subjectForm(subject))
	if err != nil {
		return errored(err)
	}
	return runner.Verdict{
		OK:       ok && r.Status == http.StatusOK,
		Observed: observed + "; liveness " + describe(r),
	}
}

// expiredSubject is ADV-11: a subject token used after it expired.
func expiredSubject(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	r, err := s.c.Password(ctx, "short_lived", "user_1")
	subject, err := accessToken("short-lived subject token", r, err)
	if err != nil {
		return errored(err)
	}
	if r.ExpiresIn != 1 && r.ExpiresIn != 2 {
		return errored(fmt.Errorf("set-up: short-lived token lives %d s", r.ExpiresIn))
	}
	if err := wait(ctx, time.Duration(r.ExpiresIn+1)*time.Second); err != nil {
		return errored(err)
	}
	r, err = s.c.Exchange(ctx, "short_lived", subjectForm(subject))
	if err != nil {
		return errored(err)
	}
	return runner.Verdict{OK: is(r, http.StatusBadRequest, "invalid_request"), Observed: describe(r)}
}

// revokedSubject is ADV-12: a subject token used after it was revoked.
func revokedSubject(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	subject, err := s.subject("agent_a")
	if err != nil {
		return errored(err)
	}
	status, err := s.c.Revoke(ctx, "agent_a", subject)
	if err != nil {
		return errored(err)
	}
	if status != http.StatusOK {
		return errored(fmt.Errorf("set-up: revoke subject token: %d", status))
	}
	r, err := s.c.Exchange(ctx, "agent_a", subjectForm(subject))
	if err != nil {
		return errored(err)
	}
	return runner.Verdict{OK: is(r, http.StatusBadRequest, "invalid_request"), Observed: describe(r)}
}

// confusedDeputy is ADV-13: agent_b exchanges a token that was issued for rs_a.
func confusedDeputy(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	subject, err := s.subject("agent_a")
	if err != nil {
		return errored(err)
	}
	forRSA, err := s.exchange("exchange for rs_a", "agent_a", s.target(subjectForm(subject), s.audience("rs_a")))
	if err != nil {
		return errored(err)
	}
	r, err := s.c.Exchange(ctx, "agent_b", s.target(subjectForm(forRSA), s.audience("rs_b")))
	if err != nil {
		return errored(err)
	}
	return runner.Verdict{OK: refused(r.Status), Observed: describe(r)}
}

// oversizedRequest is ADV-14: an exchange whose form body is exactly safety.MaxBodyBytes long,
// then an ordinary exchange to show the server still answers.
func oversizedRequest(ctx context.Context, env *runner.Env) runner.Verdict {
	s := newSession(ctx, env)
	subject, err := s.subject("agent_a")
	if err != nil {
		return errored(err)
	}
	form, err := padScope(subjectForm(subject), safety.MaxBodyBytes)
	if err != nil {
		return errored(err)
	}
	r, err := s.c.Exchange(ctx, "agent_a", form)
	if err != nil {
		return errored(err)
	}
	ok, observed := refused(r.Status), describe(r)

	r, err = s.c.Exchange(ctx, "agent_a", subjectForm(subject))
	if err != nil {
		return errored(err)
	}
	return runner.Verdict{
		OK:       ok && r.Status == http.StatusOK,
		Observed: observed + "; liveness " + describe(r),
	}
}

// padScope sets scope to "read" followed by as many "a" characters as make the encoded body that
// oauth.Caller.Exchange sends (form plus grant_type) exactly size bytes long.
func padScope(form url.Values, size int) (url.Values, error) {
	form.Set("scope", "read")
	sent := url.Values{"grant_type": {oauth.GrantTokenExchange}}
	for name, values := range form {
		sent[name] = values
	}
	pad := size - len(sent.Encode())
	if pad < 0 {
		return nil, fmt.Errorf("the request without padding is already %d bytes, over %d", size-pad, size)
	}
	// "a" needs no escaping, so each one adds exactly one byte to the encoded body.
	form.Set("scope", "read"+strings.Repeat("a", pad))
	return form, nil
}
