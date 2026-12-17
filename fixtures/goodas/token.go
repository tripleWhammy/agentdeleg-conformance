package goodas

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

// Grant types and token-type URNs.
const (
	grantPassword          = "password"
	grantClientCredentials = "client_credentials"
	grantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"

	typeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	typeJWT         = "urn:ietf:params:oauth:token-type:jwt"
)

// jtiBytes is the number of random bytes in a jti (16 hex characters).
const jtiBytes = 8

// grant is what a successful grant hands to the response writer.
type grant struct {
	client   *Client
	claims   jwtutil.Claims // sub, aud and the grant's own claims; issue adds the rest
	scope    []string
	exchange bool
}

// serveToken is the token endpoint.
func (s *Server) serveToken(w http.ResponseWriter, r *http.Request) {
	f, c, e := s.authenticatedForm(r)
	if e != nil {
		writeError(w, e)
		return
	}
	now := s.now()
	var g *grant
	switch gt := f.get("grant_type"); gt {
	case "":
		e = badRequest(errInvalidRequest, "grant_type is missing")
	case grantPassword:
		g, e = s.passwordGrant(f, c)
	case grantClientCredentials:
		g = &grant{client: c, claims: jwtutil.Claims{"sub": c.ID, "aud": s.opts.Issuer}}
	case grantTokenExchange:
		g, e = s.exchangeGrant(f, c, now)
	default:
		e = badRequest(errUnsupportedGrantType, "grant_type is not supported here")
	}
	if e != nil {
		writeError(w, e)
		return
	}
	body, err := s.issue(g, now)
	if err != nil {
		writeError(w, &oauthError{status: http.StatusInternalServerError, code: "server_error", desc: "the token could not be issued"})
		return
	}
	writeJSON(w, http.StatusOK, body)
}

// issue signs the token of g and returns the token response.
func (s *Server) issue(g *grant, now time.Time) (map[string]any, error) {
	ttl := g.client.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	secs := int64(ttl / time.Second)
	if secs < 1 {
		secs = 1
	}
	jti := make([]byte, jtiBytes)
	if _, err := rand.Read(jti); err != nil {
		return nil, err
	}
	iat := now.Unix()
	claims := jwtutil.Claims{
		"iss":       s.opts.Issuer,
		"client_id": g.client.ID,
		"iat":       iat,
		"exp":       iat + secs,
		"jti":       hex.EncodeToString(jti),
	}
	for k, v := range g.claims {
		claims[k] = v
	}
	scope := strings.Join(g.scope, " ")
	if scope != "" {
		claims["scope"] = scope
	}
	tok, err := jwtutil.Sign(s.key, claims)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": secs}
	if scope != "" && !s.mut(MutNoScopeInResponse) {
		body["scope"] = scope
	}
	if g.exchange && !s.mut(MutNoIssuedTokenType) {
		body["issued_token_type"] = typeAccessToken
	}
	return body, nil
}

// passwordGrant is the resource owner password credentials grant.
func (s *Server) passwordGrant(f form, c *Client) (*grant, *oauthError) {
	username, password := f.get("username"), f.get("password")
	if username == "" || password == "" {
		return nil, badRequest(errInvalidGrant, "username and password are required")
	}
	u, ok := s.users[username]
	if !ok || !equalSecret(password, u.Password) {
		return nil, badRequest(errInvalidGrant, "the username or password is wrong")
	}
	scope := scopeList(f.get("scope"))
	if len(scope) == 0 {
		scope = append([]string(nil), u.Scope...)
	} else if !subset(scope, u.Scope) {
		return nil, badRequest(errInvalidScope, "a requested scope is outside the user's scope")
	}
	claims := jwtutil.Claims{"sub": u.Username, "aud": s.opts.Issuer}
	if u.MayAct != "" {
		claims["may_act"] = map[string]any{"sub": u.MayAct}
	}
	return &grant{client: c, claims: claims, scope: scope}, nil
}

// exchangeGrant is the RFC 8693 token exchange; the numbered steps are those of the contract.
func (s *Server) exchangeGrant(f form, c *Client, now time.Time) (*grant, *oauthError) {
	invalid := func(desc string) (*grant, *oauthError) { return nil, badRequest(errInvalidRequest, desc) }

	// 1 to 4: parameters.
	subjectToken := f.get("subject_token")
	if subjectToken == "" {
		if s.mut(MutInvalidGrantOnMissingSubj) {
			return nil, badRequest(errInvalidGrant, "subject_token is missing")
		}
		return invalid("subject_token is missing")
	}
	switch st := f.get("subject_token_type"); {
	case st == "":
		if !s.mut(MutAcceptMissingSubjectType) {
			return invalid("subject_token_type is missing")
		}
	case !knownTokenType(st):
		return invalid("subject_token_type is not supported")
	}
	actorToken, actorType := f.get("actor_token"), f.get("actor_token_type")
	switch {
	case actorType != "" && actorToken == "":
		return invalid("actor_token_type is present without actor_token")
	case actorToken != "" && actorType == "" && !s.mut(MutIgnoreActorTokenType):
		return invalid("actor_token is present without actor_token_type")
	case actorType != "" && !knownTokenType(actorType):
		return invalid("actor_token_type is not supported")
	}
	if rt := f.get("requested_token_type"); rt != "" && !knownTokenType(rt) {
		return invalid("requested_token_type is not supported")
	}

	// 5: the subject token.
	subject, err := jwtutil.Verify(subjectToken, s.publicKeys())
	if err != nil {
		return invalid("subject_token is not a valid token of this server")
	}
	if !s.mut(MutAcceptExpiredSubject) && expired(subject, now) {
		return invalid("subject_token is expired")
	}
	if !s.mut(MutIgnoreRevocation) && s.revoked(stringClaim(subject, "jti")) {
		return invalid("subject_token is revoked")
	}
	if !s.audienceAccepts(subject, c) {
		return invalid("subject_token is not meant for this client")
	}
	subjectSub := stringClaim(subject, "sub")
	if subjectSub == "" {
		return invalid("subject_token has no sub")
	}

	// 6: the actor token.
	actor := ""
	if actorToken != "" {
		var claims jwtutil.Claims
		if s.mut(MutTrustAnyIssuer) {
			_, claims, err = jwtutil.Parse(actorToken)
		} else {
			claims, err = jwtutil.Verify(actorToken, s.publicKeys())
		}
		if err != nil {
			return invalid("actor_token is not a valid token of this server")
		}
		if !s.mut(MutAcceptExpiredActor) && expired(claims, now) {
			return invalid("actor_token is expired")
		}
		if !s.mut(MutIgnoreRevocation) && s.revoked(stringClaim(claims, "jti")) {
			return invalid("actor_token is revoked")
		}
		if stringClaim(claims, "client_id") != c.ID {
			return invalid("actor_token was not issued to this client")
		}
		if actor = stringClaim(claims, "sub"); actor == "" {
			return invalid("actor_token has no sub")
		}
	}

	// 7: may_act.
	if mayAct, ok := subject["may_act"].(map[string]any); ok && actor != "" && !s.mut(MutIgnoreMayAct) {
		if sub, _ := mayAct["sub"].(string); sub != actor {
			return invalid("the actor is not named by the subject token's may_act")
		}
	}

	// 8: targets.
	targets, e := s.targets(f, c)
	if e != nil {
		return nil, e
	}

	// 9: scope.
	have := scopeList(stringClaim(subject, "scope"))
	scope := scopeList(f.get("scope"))
	if len(scope) == 0 {
		scope = have
	} else if !s.mut(MutAllowScopeWidening) && !subset(scope, have) {
		return nil, badRequest(errInvalidScope, "a requested scope is outside the subject token's scope")
	}

	// 10: act.
	claims := jwtutil.Claims{"sub": subjectSub}
	if actor != "" {
		if 1+jwtutil.ActDepth(subject) > s.maxDepth {
			return invalid("the delegation chain would be deeper than this server allows")
		}
		act := map[string]any{"sub": actor}
		if inner, ok := subject["act"].(map[string]any); ok {
			act["act"] = inner
		}
		claims["act"] = act
	} else if prior, ok := subject["act"]; ok {
		claims["act"] = prior
	}

	// 11: audience.
	switch len(targets) {
	case 0:
		claims["aud"] = s.opts.Issuer
	case 1:
		claims["aud"] = targets[0]
	default:
		claims["aud"] = targets
	}
	return &grant{client: c, claims: claims, scope: scope, exchange: true}, nil
}

// targets checks the audience and resource parameters and returns the target list: every
// audience, then every resource, in request order, first occurrence kept.
func (s *Server) targets(f form, c *Client) ([]string, *oauthError) {
	resources := f.all("resource")
	for _, res := range resources {
		if !absoluteURI(res) {
			return nil, badRequest(errInvalidTarget, "resource must be an absolute URI without a fragment")
		}
	}
	var list []string
	seen := map[string]bool{}
	for _, t := range append(f.all("audience"), resources...) {
		if !seen[t] {
			seen[t] = true
			list = append(list, t)
		}
	}
	for _, t := range list {
		_, isClient := s.clients[t]
		known := s.audiences[t]
		if !known && !isClient && !s.mut(MutIssueForUnknownTarget) {
			return nil, badRequest(errInvalidTarget, "a requested audience or resource is unknown")
		}
		if known && !contains(c.MayRequest, t) {
			return nil, badRequest(errInvalidTarget, "this client may not request a token for that audience or resource")
		}
	}
	return list, nil
}

// audienceAccepts reports whether the aud of claims names this server, the client c, or an
// audience c serves.
func (s *Server) audienceAccepts(claims jwtutil.Claims, c *Client) bool {
	for _, a := range audValues(claims["aud"]) {
		if a == s.opts.Issuer || a == c.ID || contains(c.Serves, a) {
			return true
		}
	}
	return false
}

// publicKeys is the server's verification key set.
func (s *Server) publicKeys() []jwtutil.PublicKey {
	return []jwtutil.PublicKey{s.key.Public()}
}

func knownTokenType(t string) bool { return t == typeAccessToken || t == typeJWT }

// absoluteURI reports whether v is a URI with a scheme and a host and no fragment.
func absoluteURI(v string) bool {
	if strings.Contains(v, "#") {
		return false
	}
	u, err := url.Parse(v)
	return err == nil && u.Scheme != "" && u.Host != ""
}

// expired reports whether claims has no usable exp, or exp <= now.
func expired(claims jwtutil.Claims, now time.Time) bool {
	exp, ok := numberClaim(claims["exp"])
	return !ok || exp <= float64(now.Unix())
}

// numberClaim reads a JSON number as decoded or as built with Claims.
func numberClaim(v any) (float64, bool) {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case int64:
		f = float64(n)
	case int:
		f = float64(n)
	case json.Number:
		var err error
		if f, err = n.Float64(); err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	return f, !math.IsNaN(f)
}

func stringClaim(claims jwtutil.Claims, name string) string {
	v, _ := claims[name].(string)
	return v
}

// audValues returns aud as a list, whether it is a string or an array.
func audValues(v any) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
	case []string:
		return a
	case []any:
		out := make([]string, 0, len(a))
		for _, x := range a {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// scopeList splits a scope string into names, in order, each name once.
func scopeList(scope string) []string {
	var out []string
	for _, name := range strings.Fields(scope) {
		if !contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// subset reports whether every name in want is in have.
func subset(want, have []string) bool {
	for _, w := range want {
		if !contains(have, w) {
			return false
		}
	}
	return true
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
