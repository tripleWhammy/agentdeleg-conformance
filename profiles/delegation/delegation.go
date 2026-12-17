// Package delegation implements the delegation profile: DEL-01 to DEL-08.
package delegation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/oauth"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

// Client and user keys of the target file.
const (
	agentA     = "agent_a"
	agentB     = "agent_b"
	shortLived = "short_lived"
	user       = "user_1"
)

const (
	forgedLifetime = 300 * time.Second
	maxShownBytes  = 128 // longest server-supplied value repeated in Observed
	maxShortLife   = 2   // seconds a token of the short-lived client may live
)

var errNotJWT = errors.New("issued token is not a JWT")

// Tests returns one test per catalogue entry of the profile, in catalogue order.
func Tests() []runner.Test {
	return []runner.Test{
		test("DEL-01", actorRecorded),
		test("DEL-02", withoutActor),
		test("DEL-03", twoHops),
		test("DEL-04", actIdentifiesActor),
		test("DEL-05", threeHops),
		test("DEL-06", mayActRefuses),
		test("DEL-07", untrustedActor),
		test("DEL-08", expiredActor),
	}
}

// session is the state of one test run.
type session struct {
	env    *runner.Env
	caller oauth.Caller
	issued []string // every access token received, which Observed must never repeat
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

// actorRecorded is DEL-01.
func actorRecorded(ctx context.Context, s *session) (runner.Verdict, error) {
	res, err := s.directExchange(ctx)
	if err != nil {
		return runner.Verdict{}, err
	}
	if res.Status != http.StatusOK {
		return runner.Verdict{Observed: s.observed(res)}, nil
	}
	claims, err := claimsOf(res.AccessToken)
	if err != nil {
		return runner.Verdict{}, err
	}
	if _, ok := claims["act"]; !ok {
		return runner.Verdict{Observed: "200 no act claim"}, nil
	}
	sub := currentActor(claims)
	return runner.Verdict{OK: sub == s.clientID(agentA), Observed: "200 act.sub=" + s.show(sub)}, nil
}

// withoutActor is DEL-02.
func withoutActor(ctx context.Context, s *session) (runner.Verdict, error) {
	subject, err := s.subject(ctx, agentA)
	if err != nil {
		return runner.Verdict{}, err
	}
	res, err := s.exchange(ctx, agentA, subjectForm(subject))
	if err != nil {
		return runner.Verdict{}, err
	}
	if res.Status != http.StatusOK {
		return runner.Verdict{Observed: s.observed(res)}, nil
	}
	claims, err := claimsOf(res.AccessToken)
	if err != nil {
		return runner.Verdict{}, err
	}
	if _, ok := claims["act"]; !ok {
		return runner.Verdict{OK: true, Observed: "200 impersonation"}, nil
	}
	return runner.Verdict{OK: true, Observed: "200 delegation act.sub=" + s.show(currentActor(claims))}, nil
}

// twoHops is DEL-03.
func twoHops(ctx context.Context, s *session) (runner.Verdict, error) {
	return s.chain(ctx, []hop{
		{client: agentA, param: "audience", value: s.clientID(agentB)},
		{client: agentB, param: s.targetParam(), value: s.audience("rs_b")},
	})
}

// actIdentifiesActor is DEL-04.
func actIdentifiesActor(ctx context.Context, s *session) (runner.Verdict, error) {
	res, err := s.directExchange(ctx)
	if err != nil {
		return runner.Verdict{}, err
	}
	if res.Status != http.StatusOK {
		return runner.Verdict{}, s.setupError("exchange", res)
	}
	claims, err := claimsOf(res.AccessToken)
	if err != nil {
		return runner.Verdict{}, err
	}
	raw, ok := claims["act"]
	if !ok {
		return runner.Verdict{Observed: "200 no act claim"}, nil
	}
	act, ok := raw.(map[string]any)
	if !ok {
		return runner.Verdict{Observed: "200 act is not an object"}, nil
	}
	if sub, ok := act["sub"].(string); !ok || sub == "" {
		return runner.Verdict{Observed: "200 act without a string sub"}, nil
	}
	return runner.Verdict{OK: true, Observed: "200 act.sub=" + s.show(currentActor(claims))}, nil
}

// threeHops is DEL-05.
func threeHops(ctx context.Context, s *session) (runner.Verdict, error) {
	return s.chain(ctx, []hop{
		{client: agentA, param: "audience", value: s.clientID(agentB)},
		{client: agentB, param: "audience", value: s.clientID(agentA)},
		{client: agentA, param: s.targetParam(), value: s.audience("rs_a")},
	})
}

// mayActRefuses is DEL-06.
func mayActRefuses(ctx context.Context, s *session) (runner.Verdict, error) {
	subject, err := s.subject(ctx, agentB)
	if err != nil {
		return runner.Verdict{}, err
	}
	actor, err := s.actor(ctx, agentB)
	if err != nil {
		return runner.Verdict{}, err
	}
	res, err := s.exchange(ctx, agentB, delegationForm(subject, actor.AccessToken))
	if err != nil {
		return runner.Verdict{}, err
	}
	refused := res.Status >= 400 && res.Status <= 499
	return runner.Verdict{OK: refused, Observed: s.observed(res)}, nil
}

// untrustedActor is DEL-07.
func untrustedActor(ctx context.Context, s *session) (runner.Verdict, error) {
	subject, err := s.subject(ctx, agentA)
	if err != nil {
		return runner.Verdict{}, err
	}
	genuine, err := s.actor(ctx, agentA)
	if err != nil {
		return runner.Verdict{}, err
	}
	forged, err := s.forge(genuine.AccessToken)
	if err != nil {
		return runner.Verdict{}, err
	}
	return s.wantInvalidRequest(ctx, agentA, delegationForm(subject, forged))
}

// expiredActor is DEL-08. Its subject is an exchanged token, which carries no may_act, so the
// expired actor token is the only thing wrong with the judged request.
func expiredActor(ctx context.Context, s *session) (runner.Verdict, error) {
	subject, err := s.subject(ctx, agentA)
	if err != nil {
		return runner.Verdict{}, err
	}
	form := subjectForm(subject)
	form.Set("audience", s.clientID(shortLived))
	res, err := s.exchange(ctx, agentA, form)
	if err != nil {
		return runner.Verdict{}, err
	}
	exchanged, err := s.setup("exchange", res)
	if err != nil {
		return runner.Verdict{}, err
	}
	actor, err := s.actor(ctx, shortLived)
	if err != nil {
		return runner.Verdict{}, err
	}
	if actor.ExpiresIn < 1 || actor.ExpiresIn > maxShortLife {
		return runner.Verdict{}, fmt.Errorf("set-up: short-lived token lives %d s", actor.ExpiresIn)
	}
	if err := wait(ctx, time.Duration(actor.ExpiresIn+1)*time.Second); err != nil {
		return runner.Verdict{}, err
	}
	return s.wantInvalidRequest(ctx, shortLived, delegationForm(exchanged.AccessToken, actor.AccessToken))
}

// hop is one exchange of a chain: who sends it and which target it asks for.
type hop struct {
	client, param, value string
}

// chain runs the hops, each fed by the token of the one before, and judges the act chain of the
// last token: every client of the hops, newest first. A hop that is not 200 is judged.
func (s *session) chain(ctx context.Context, hops []hop) (runner.Verdict, error) {
	token, err := s.subject(ctx, agentA)
	if err != nil {
		return runner.Verdict{}, err
	}
	var want []string
	for i, h := range hops {
		actor, err := s.actor(ctx, h.client)
		if err != nil {
			return runner.Verdict{}, err
		}
		form := delegationForm(token, actor.AccessToken)
		form.Set(h.param, h.value)
		res, err := s.exchange(ctx, h.client, form)
		if err != nil {
			return runner.Verdict{}, err
		}
		if res.Status != http.StatusOK {
			return runner.Verdict{Observed: fmt.Sprintf("%s at hop %d", s.observed(res), i+1)}, nil
		}
		if res.AccessToken == "" {
			return runner.Verdict{Observed: fmt.Sprintf("200 without access_token at hop %d", i+1)}, nil
		}
		token = res.AccessToken
		want = slices.Insert(want, 0, s.clientID(h.client))
	}
	claims, err := claimsOf(token)
	if err != nil {
		return runner.Verdict{}, err
	}
	got := jwtutil.ActChain(claims)
	if len(got) == 0 {
		return runner.Verdict{Observed: "200 no act claim"}, nil
	}
	return runner.Verdict{
		OK:       slices.Equal(got, want),
		Observed: "200 act chain=" + s.show(strings.Join(got, ",")),
	}, nil
}

// directExchange is the request of DEL-01 and DEL-04: agent_a exchanges S with its actor token.
func (s *session) directExchange(ctx context.Context) (*oauth.TokenResponse, error) {
	subject, err := s.subject(ctx, agentA)
	if err != nil {
		return nil, err
	}
	actor, err := s.actor(ctx, agentA)
	if err != nil {
		return nil, err
	}
	return s.exchange(ctx, agentA, delegationForm(subject, actor.AccessToken))
}

// wantInvalidRequest sends the judged exchange of a test that must get 400 invalid_request.
func (s *session) wantInvalidRequest(ctx context.Context, client string, form url.Values) (runner.Verdict, error) {
	res, err := s.exchange(ctx, client, form)
	if err != nil {
		return runner.Verdict{}, err
	}
	ok := res.Status == http.StatusBadRequest && res.Error == "invalid_request"
	return runner.Verdict{OK: ok, Observed: s.observed(res)}, nil
}

// subject is S(client): the subject token of user_1 through client.
func (s *session) subject(ctx context.Context, client string) (string, error) {
	res, err := s.caller.Password(ctx, client, user)
	if err != nil {
		return "", err
	}
	s.remember(res)
	set, err := s.setup("password grant for "+client, res)
	if err != nil {
		return "", err
	}
	return set.AccessToken, nil
}

// actor is A(client): the actor token of client.
func (s *session) actor(ctx context.Context, client string) (*oauth.TokenResponse, error) {
	res, err := s.caller.ClientCredentials(ctx, client)
	if err != nil {
		return nil, err
	}
	s.remember(res)
	return s.setup("client credentials grant for "+client, res)
}

func (s *session) exchange(ctx context.Context, client string, form url.Values) (*oauth.TokenResponse, error) {
	res, err := s.caller.Exchange(ctx, client, form)
	if err != nil {
		return nil, err
	}
	s.remember(res)
	return res, nil
}

func (s *session) remember(res *oauth.TokenResponse) {
	if res.AccessToken != "" {
		s.issued = append(s.issued, res.AccessToken)
	}
}

// setup passes a set-up response on when it is a 200 with an access token.
func (s *session) setup(step string, res *oauth.TokenResponse) (*oauth.TokenResponse, error) {
	if res.Status != http.StatusOK || res.AccessToken == "" {
		return nil, s.setupError(step, res)
	}
	return res, nil
}

func (s *session) setupError(step string, res *oauth.TokenResponse) error {
	return fmt.Errorf("set-up: %s: %s", step, s.observed(res))
}

// forge is F of DEL-07: the claims of the genuine actor token, signed with a key the target has
// never seen, under the genuine key id.
func (s *session) forge(genuine string) (string, error) {
	key, err := jwtutil.GenerateKey(jwtutil.RS256)
	if err != nil {
		return "", err
	}
	header, parsed, err := jwtutil.Parse(genuine)
	var claims jwtutil.Claims
	if err == nil {
		jti := make([]byte, 16)
		if _, err := rand.Read(jti); err != nil {
			return "", fmt.Errorf("delegation: new jti: %w", err)
		}
		claims = maps.Clone(parsed)
		claims["jti"] = hex.EncodeToString(jti)
		key.KID, _ = header["kid"].(string)
	} else {
		// An opaque actor token: there is nothing to copy.
		now := time.Now()
		id := s.clientID(agentA)
		claims = jwtutil.Claims{
			"iss":       s.env.Target.AuthorizationServer.Issuer,
			"sub":       id,
			"client_id": id,
			"iat":       now.Unix(),
			"exp":       now.Add(forgedLifetime).Unix(),
		}
	}
	return jwtutil.Sign(key, claims)
}

func (s *session) clientID(key string) string { return s.env.Target.Clients[key].ID }

func (s *session) audience(server string) string {
	return s.env.Target.ResourceServers[server].Audience
}

// targetParam is the parameter that "target=X" stands for.
func (s *session) targetParam() string {
	if s.env.Target.Capabilities.ResourceParam {
		return "resource"
	}
	return "audience"
}

// observed is the status of a response and its error code, when it has one.
func (s *session) observed(res *oauth.TokenResponse) string {
	if res.Error == "" {
		return fmt.Sprintf("%d", res.Status)
	}
	return fmt.Sprintf("%d %s", res.Status, s.show(res.Error))
}

// show makes a value the target chose safe to repeat: a long one, or one that holds a token or a
// secret of this run, is withheld.
func (s *session) show(value string) string {
	if len(value) > maxShownBytes {
		return "(withheld)"
	}
	for _, secret := range s.issued {
		if strings.Contains(value, secret) {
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

func delegationForm(subject, actor string) url.Values {
	form := subjectForm(subject)
	form.Set("actor_token", actor)
	form.Set("actor_token_type", oauth.TypeAccessToken)
	return form
}

func claimsOf(token string) (jwtutil.Claims, error) {
	_, claims, err := jwtutil.Parse(token)
	if err != nil {
		return nil, errNotJWT
	}
	return claims, nil
}

// currentActor is act.sub, or "" when there is none.
func currentActor(claims jwtutil.Claims) string {
	if chain := jwtutil.ActChain(claims); len(chain) > 0 {
		return chain[0]
	}
	return ""
}

// wait pauses for d, or until ctx is done.
func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
