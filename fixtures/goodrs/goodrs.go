// Package goodrs is the known-good resource server fixture: it enforces the audience and the
// current actor, and calls the echo sink downstream with an exchanged token (FR-7).
package goodrs

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

// PathResource is the one protected path.
const PathResource = "/resource"

// MutUsesPriorActor makes the server authorise on any actor in the chain (the bad variant).
const MutUsesPriorActor = "rs-uses-prior-actor"

// defaultTimeout bounds every outgoing call made with the default client.
const defaultTimeout = 5 * time.Second

// Downstream describes the call the server makes with an exchanged token.
type Downstream struct {
	TokenEndpoint string // the AS token endpoint
	ClientID      string // this resource server's own client at the AS
	ClientSecret  string
	Audience      string // the audience of the exchanged token
	URL           string // where the exchanged token is sent (the echo sink)
}

// Options configure a Server.
type Options struct {
	Audience    string           // this server's audience; a token must carry it in aud
	Issuer      string           // the only trusted iss
	JWKSURL     string           // where the issuer's keys are fetched
	AllowActors []string         // subs that may be the current actor
	Downstream  *Downstream      // nil means no downstream call
	Mutations   []string         // MutUsesPriorActor or empty
	Now         func() time.Time // nil means time.Now
	Client      *http.Client     // for JWKS and downstream calls; nil means a client with a 5 s timeout
}

// Server is the fixture.
type Server struct {
	opts Options

	priorActor bool            // MutUsesPriorActor is on
	allow      map[string]bool // AllowActors as a set
	client     *http.Client
	now        func() time.Time

	mu   sync.Mutex
	keys []jwtutil.PublicKey // the kept JWK Set; nil until a fetch succeeds
}

// New builds a server.
func New(o Options) (*Server, error) {
	switch {
	case o.Audience == "":
		return nil, errors.New("goodrs: Audience is empty")
	case o.Issuer == "":
		return nil, errors.New("goodrs: Issuer is empty")
	case o.JWKSURL == "":
		return nil, errors.New("goodrs: JWKSURL is empty")
	}
	s := &Server{allow: make(map[string]bool, len(o.AllowActors))}
	for _, m := range o.Mutations {
		if m != MutUsesPriorActor {
			return nil, fmt.Errorf("goodrs: unknown mutation %q", m)
		}
		s.priorActor = true
	}
	if d := o.Downstream; d != nil {
		switch {
		case d.TokenEndpoint == "":
			return nil, errors.New("goodrs: Downstream.TokenEndpoint is empty")
		case d.ClientID == "":
			return nil, errors.New("goodrs: Downstream.ClientID is empty")
		case d.Audience == "":
			return nil, errors.New("goodrs: Downstream.Audience is empty")
		case d.URL == "":
			return nil, errors.New("goodrs: Downstream.URL is empty")
		}
		copied := *d
		o.Downstream = &copied
	}
	o.AllowActors = append([]string(nil), o.AllowActors...)
	o.Mutations = append([]string(nil), o.Mutations...)
	for _, a := range o.AllowActors {
		s.allow[a] = true
	}
	s.client = o.Client
	if s.client == nil {
		s.client = &http.Client{
			Timeout: defaultTimeout,
			// A redirect is an answer, not a reason to send a token somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	s.now = o.Now
	if s.now == nil {
		s.now = time.Now
	}
	s.opts = o
	return s, nil
}

// Handler serves PathResource.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

const (
	challengeBearer  = "Bearer"
	challengeInvalid = `Bearer error="invalid_token"`
)

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != PathResource {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 1. A bearer token.
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token = strings.TrimSpace(token)
	if !ok || token == "" {
		unauthorized(w, challengeBearer)
		return
	}

	// 2 and 3. Keys and signature.
	claims, status := s.verify(r, token)
	if status != 0 {
		if status == http.StatusUnauthorized {
			unauthorized(w, challengeInvalid)
		} else {
			http.Error(w, "the issuer's keys are not available", status)
		}
		return
	}

	// 4 to 6. Issuer, expiry, audience.
	if iss, _ := claims["iss"].(string); iss != s.opts.Issuer || s.expired(claims["exp"]) || !s.forMe(claims["aud"]) {
		unauthorized(w, challengeInvalid)
		return
	}

	// 7. The current actor.
	act, isObject := claims["act"].(map[string]any)
	if !isObject || act == nil || !s.actorAllowed(claims, act) {
		http.Error(w, "the current actor is not allowed", http.StatusForbidden)
		return
	}

	// 8. The downstream call with an exchanged token.
	downstream := false
	if s.opts.Downstream != nil {
		if err := s.callDownstream(r, token); err != nil {
			http.Error(w, "downstream call failed", http.StatusBadGateway)
			return
		}
		downstream = true
	}

	// 9. The answer.
	body, err := json.Marshal(map[string]any{"sub": claims["sub"], "actor": act["sub"], "downstream": downstream})
	if err != nil {
		http.Error(w, "cannot encode the answer", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func unauthorized(w http.ResponseWriter, challenge string) {
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// verify checks the signature of token, fetching the JWK Set when none is kept and once more when
// no kept key matches. It returns the claims, or the status to answer (503 or 401).
func (s *Server) verify(r *http.Request, token string) (jwtutil.Claims, int) {
	keys := s.keptKeys()
	fetched := false
	if len(keys) == 0 {
		var err error
		if keys, err = s.fetchKeys(r); err != nil {
			return nil, http.StatusServiceUnavailable
		}
		fetched = true
	}
	claims, err := jwtutil.Verify(token, keys)
	if errors.Is(err, jwtutil.ErrNoMatchingKey) && !fetched {
		if fresh, ferr := s.fetchKeys(r); ferr == nil {
			claims, err = jwtutil.Verify(token, fresh)
		}
	}
	if err != nil {
		return nil, http.StatusUnauthorized
	}
	return claims, 0
}

func (s *Server) keptKeys() []jwtutil.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys
}

// fetchKeys fetches the JWK Set and keeps it when the fetch succeeds; a failure keeps the old keys.
func (s *Server) fetchKeys(r *http.Request) ([]jwtutil.PublicKey, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.opts.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	data, err := readCapped(res)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("goodrs: JWKS answered %d", res.StatusCode)
	}
	keys, err := jwtutil.ParseJWKS(data)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("goodrs: JWKS has no key")
	}
	s.mu.Lock()
	s.keys = keys
	s.mu.Unlock()
	return keys, nil
}

// expired reports whether exp is missing, not a number, or not after now.
func (s *Server) expired(exp any) bool {
	var v float64
	switch e := exp.(type) {
	case float64:
		v = e
	case json.Number:
		f, err := e.Float64()
		if err != nil {
			return true
		}
		v = f
	default:
		return true
	}
	now := float64(s.now().UnixNano()) / float64(time.Second)
	return v <= now
}

// forMe reports whether aud, a string or an array of strings, contains this server's audience.
func (s *Server) forMe(aud any) bool {
	switch a := aud.(type) {
	case string:
		return a == s.opts.Audience
	case []any:
		found := false
		for _, x := range a {
			v, ok := x.(string)
			if !ok {
				return false
			}
			found = found || v == s.opts.Audience
		}
		return found
	}
	return false
}

// actorAllowed decides on the current actor alone, or on any actor in the chain when the
// MutUsesPriorActor mutation is on.
func (s *Server) actorAllowed(claims jwtutil.Claims, act map[string]any) bool {
	if sub, ok := act["sub"].(string); ok && s.allow[sub] {
		return true
	}
	if !s.priorActor {
		return false
	}
	for _, sub := range jwtutil.ActChain(claims) {
		if sub != "" && s.allow[sub] {
			return true
		}
	}
	return false
}
