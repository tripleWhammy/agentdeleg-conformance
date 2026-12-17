// Package goodas is the known-good authorization server fixture: a minimal RFC 8693 AS.
package goodas

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

// Paths under Options.Issuer.
const (
	PathToken      = "/token"
	PathJWKS       = "/jwks"
	PathMetadata   = "/.well-known/oauth-authorization-server"
	PathIntrospect = "/introspect"
	PathRevoke     = "/revoke"
)

// Defaults.
const (
	DefaultTTL         = 5 * time.Minute
	DefaultMaxActDepth = 4
)

// Mutation names: each switches off exactly one check.
const (
	MutIgnoreActorTokenType      = "ignore-actor-token-type"
	MutTrustAnyIssuer            = "trust-any-issuer"
	MutNoScopeInResponse         = "no-scope-in-response"
	MutNoIssuedTokenType         = "no-issued-token-type"
	MutAcceptMissingSubjectType  = "accept-missing-subject-token-type"
	MutInvalidGrantOnMissingSubj = "invalid-grant-on-missing-subject"
	MutAcceptExpiredSubject      = "accept-expired-subject"
	MutAcceptExpiredActor        = "accept-expired-actor"
	MutIgnoreRevocation          = "ignore-revocation"
	MutIgnoreMayAct              = "ignore-may-act"
	MutAllowScopeWidening        = "allow-scope-widening"
	MutIssueForUnknownTarget     = "issue-for-unknown-target"
)

// allMutations is the set New accepts; Mutations returns it sorted.
var allMutations = []string{
	MutIgnoreActorTokenType,
	MutTrustAnyIssuer,
	MutNoScopeInResponse,
	MutNoIssuedTokenType,
	MutAcceptMissingSubjectType,
	MutInvalidGrantOnMissingSubj,
	MutAcceptExpiredSubject,
	MutAcceptExpiredActor,
	MutIgnoreRevocation,
	MutIgnoreMayAct,
	MutAllowScopeWidening,
	MutIssueForUnknownTarget,
}

// Client is a registered OAuth client.
type Client struct {
	ID         string
	Secret     string
	MayRequest []string      // audiences this client may ask tokens for
	Serves     []string      // audiences this client receives tokens for (a resource server's own client)
	TTL        time.Duration // lifetime of tokens issued to this client; 0 means DefaultTTL
}

// User is a resource owner.
type User struct {
	Username string
	Password string
	Scope    []string // the scope of the user's tokens
	MayAct   string   // when set, the user's tokens carry may_act {"sub": MayAct}
}

// Options configure a Server.
type Options struct {
	Issuer      string // base URL the handler is served at, no trailing slash
	Clients     []Client
	Users       []User
	Audiences   []string         // resource server audiences the server issues tokens for
	MaxActDepth int              // deepest act chain issued; 0 means DefaultMaxActDepth
	Mutations   []string         // Mut* names; empty means conforming
	Now         func() time.Time // nil means time.Now
}

// Server is the fixture.
type Server struct {
	opts Options

	key       *jwtutil.Key
	clients   map[string]*Client
	users     map[string]*User
	audiences map[string]bool
	muts      map[string]bool
	maxDepth  int
	now       func() time.Time
	jwks      []byte // the JWK Set of key, served at PathJWKS

	revokedMu  sync.Mutex          // guards revokedJTI
	revokedJTI map[string]struct{} // jti of every token revoked at PathRevoke
}

// Mutations returns every mutation name New accepts, sorted.
func Mutations() []string {
	out := append([]string(nil), allMutations...)
	sort.Strings(out)
	return out
}

// New builds a server with a fresh RS256 signing key.
func New(o Options) (*Server, error) {
	if o.Issuer == "" {
		return nil, errors.New("goodas: empty Issuer")
	}
	if o.MaxActDepth < 0 {
		return nil, fmt.Errorf("goodas: negative MaxActDepth %d", o.MaxActDepth)
	}
	known := make(map[string]bool, len(allMutations))
	for _, m := range allMutations {
		known[m] = true
	}
	muts := make(map[string]bool, len(o.Mutations))
	for _, m := range o.Mutations {
		if !known[m] {
			return nil, fmt.Errorf("goodas: unknown mutation %q", m)
		}
		muts[m] = true
	}
	clients := make(map[string]*Client, len(o.Clients))
	for _, c := range o.Clients {
		if c.ID == "" {
			return nil, errors.New("goodas: client with an empty ID")
		}
		if _, dup := clients[c.ID]; dup {
			return nil, fmt.Errorf("goodas: client ID %q used twice", c.ID)
		}
		c.MayRequest = append([]string(nil), c.MayRequest...)
		c.Serves = append([]string(nil), c.Serves...)
		clients[c.ID] = &c
	}
	users := make(map[string]*User, len(o.Users))
	for _, u := range o.Users {
		if u.Username == "" {
			return nil, errors.New("goodas: user with an empty Username")
		}
		if _, dup := users[u.Username]; dup {
			return nil, fmt.Errorf("goodas: username %q used twice", u.Username)
		}
		u.Scope = append([]string(nil), u.Scope...)
		users[u.Username] = &u
	}
	audiences := make(map[string]bool, len(o.Audiences))
	for _, a := range o.Audiences {
		audiences[a] = true
	}
	key, err := jwtutil.GenerateKey(jwtutil.RS256)
	if err != nil {
		return nil, fmt.Errorf("goodas: signing key: %w", err)
	}
	jwks, err := jwtutil.JWKS(key.Public())
	if err != nil {
		return nil, fmt.Errorf("goodas: JWK Set: %w", err)
	}

	s := &Server{
		key:        key,
		clients:    clients,
		users:      users,
		audiences:  audiences,
		muts:       muts,
		maxDepth:   o.MaxActDepth,
		now:        o.Now,
		jwks:       jwks,
		revokedJTI: map[string]struct{}{},
	}
	if s.maxDepth == 0 {
		s.maxDepth = DefaultMaxActDepth
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.opts = o
	s.opts.Clients = append([]Client(nil), o.Clients...)
	s.opts.Users = append([]User(nil), o.Users...)
	s.opts.Audiences = append([]string(nil), o.Audiences...)
	s.opts.Mutations = append([]string(nil), o.Mutations...)
	return s, nil
}

// Handler serves every endpoint of the fixture.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PathToken:
			s.serveToken(w, r)
		case PathJWKS:
			s.serveJWKS(w, r)
		case PathMetadata:
			s.serveMetadata(w, r)
		case PathIntrospect:
			s.serveIntrospect(w, r)
		case PathRevoke:
			s.serveRevoke(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// mut reports whether the named mutation is switched on.
func (s *Server) mut(name string) bool { return s.muts[name] }
