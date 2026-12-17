package bad

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/echosink"
	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodrs"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
)

// The registry of the fixture world.
const (
	idAgentA     = "agent-a"
	idAgentB     = "agent-b"
	idShort      = "adc-short"
	idRSA        = "rs-a" // the client of resource server rs_a; not in the target file
	userName     = "user-1"
	envAgentA    = "ADC_AGENT_A_SECRET"
	envAgentB    = "ADC_AGENT_B_SECRET"
	envShort     = "ADC_SHORT_LIVED_SECRET"
	envUser      = "ADC_USER_1_PASSWORD"
	shortTTL     = time.Second
	maxActDepth  = 4
	secretBytes  = 16
	readTimeout  = 5 * time.Second
	fixtureLabel = "fixture-"
	version      = "0.1.0"
)

// Running is a started set of fixtures.
type Running struct {
	Target  *config.Target    // a valid target file for the fixtures; every capability true
	Env     map[string]string // environment variable name to secret value, for Target.Secrets
	SinkURL string            // base URL of the echo sink

	close func()
}

// Close stops the fixtures. It is safe to call more than once.
func (r *Running) Close() {
	if r != nil && r.close != nil {
		r.close()
	}
}

// variantName resolves what Start accepts to the name of the world: "" means Good.
func variantName(variant string) (string, error) {
	if variant == "" || variant == Good {
		return Good, nil
	}
	if slices.ContainsFunc(Variants(), func(v Variant) bool { return v.Name == variant }) {
		return variant, nil
	}
	return "", fmt.Errorf("%w %q", ErrUnknownVariant, variant)
}

// server is one fixture's listener and, once its handler exists, the base URL it is served at.
type server struct {
	listener net.Listener
	url      string
}

// listen opens n loopback listeners on ephemeral ports. On error none stays open.
func listen(n int) ([]server, error) {
	out := make([]server, 0, n)
	for range n {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			closeListeners(out)
			return nil, fmt.Errorf("bad: listen: %w", err)
		}
		out = append(out, server{listener: l, url: "http://" + l.Addr().String()})
	}
	return out, nil
}

func closeListeners(servers []server) {
	for _, s := range servers {
		_ = s.listener.Close()
	}
}

// serve serves handlers[i] on servers[i] and returns the function that stops all of them. When
// that function returns, every listener is closed and every serving goroutine has ended.
func serve(servers []server, handlers []http.Handler) func() {
	var wg sync.WaitGroup
	running := make([]*http.Server, len(servers))
	for i, s := range servers {
		hs := &http.Server{Handler: handlers[i], ReadHeaderTimeout: readTimeout}
		running[i] = hs
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Serve only returns once the server or its listener is closed.
			_ = hs.Serve(s.listener)
		}()
	}
	return sync.OnceFunc(func() {
		for _, hs := range running {
			_ = hs.Close()
		}
		// Server.Close does not know a listener whose Serve call has not started yet.
		closeListeners(servers)
		wg.Wait()
	})
}

// newSecrets returns the secrets of one world: those the target file names, by environment
// variable, and the one of rs_a's own client. Each is 16 random bytes as lower-case hex.
func newSecrets() (env map[string]string, rsSecret string, err error) {
	next := func() string {
		b := make([]byte, secretBytes)
		if _, readErr := rand.Read(b); readErr != nil {
			err = fmt.Errorf("bad: random secret: %w", readErr)
		}
		return hex.EncodeToString(b)
	}
	env = map[string]string{envAgentA: next(), envAgentB: next(), envShort: next(), envUser: next()}
	rsSecret = next()
	if err != nil {
		return nil, "", err
	}
	return env, rsSecret, nil
}

// Start listens on loopback and serves goodas, two goodrs and the echo sink.
func Start(variant string) (*Running, error) {
	name, err := variantName(variant)
	if err != nil {
		return nil, err
	}

	// Listen first, so every URL is known before any server is built.
	servers, err := listen(4)
	if err != nil {
		return nil, err
	}
	as, rsA, rsB, sink := servers[0], servers[1], servers[2], servers[3]

	env, rsSecret, err := newSecrets()
	if err != nil {
		closeListeners(servers)
		return nil, err
	}
	built, err := handlers(name, env, rsSecret, as.url, rsA.url, rsB.url, sink.url)
	if err != nil {
		closeListeners(servers)
		return nil, err
	}

	return &Running{
		Target:  target(name, as.url, rsA.url, rsB.url),
		Env:     env,
		SinkURL: sink.url,
		close:   serve(servers, built),
	}, nil
}

// handlers builds the four fixtures of the world, in the order AS, rs_a, rs_b, sink, with the one
// mutation the variant names.
func handlers(name string, env map[string]string, rsSecret, asURL, rsAURL, rsBURL, sinkURL string) ([]http.Handler, error) {
	var asMutations, rsMutations []string
	switch name {
	case Good:
	case goodrs.MutUsesPriorActor:
		rsMutations = []string{name}
	default:
		asMutations = []string{name}
	}

	agent := []string{rsAURL, rsBURL}
	authServer, err := goodas.New(goodas.Options{
		Issuer: asURL,
		Clients: []goodas.Client{
			{ID: idAgentA, Secret: env[envAgentA], MayRequest: agent},
			{ID: idAgentB, Secret: env[envAgentB], MayRequest: []string{rsBURL}},
			{ID: idShort, Secret: env[envShort], MayRequest: agent, TTL: shortTTL},
			{ID: idRSA, Secret: rsSecret, MayRequest: []string{sinkURL}, Serves: []string{rsAURL}},
		},
		Users: []goodas.User{
			{Username: userName, Password: env[envUser], Scope: []string{"read", "write"}, MayAct: idAgentA},
		},
		Audiences:   []string{rsAURL, rsBURL, sinkURL},
		MaxActDepth: maxActDepth,
		Mutations:   asMutations,
	})
	if err != nil {
		return nil, fmt.Errorf("bad: authorization server: %w", err)
	}

	resourceServer := func(audience, actor string, downstream *goodrs.Downstream) (*goodrs.Server, error) {
		s, err := goodrs.New(goodrs.Options{
			Audience:    audience,
			Issuer:      asURL,
			JWKSURL:     asURL + goodas.PathJWKS,
			AllowActors: []string{actor},
			Downstream:  downstream,
			Mutations:   rsMutations,
		})
		if err != nil {
			return nil, fmt.Errorf("bad: resource server for %s: %w", actor, err)
		}
		return s, nil
	}
	a, err := resourceServer(rsAURL, idAgentA, &goodrs.Downstream{
		TokenEndpoint: asURL + goodas.PathToken,
		ClientID:      idRSA,
		ClientSecret:  rsSecret,
		Audience:      sinkURL,
		URL:           sinkURL,
	})
	if err != nil {
		return nil, err
	}
	b, err := resourceServer(rsBURL, idAgentB, nil)
	if err != nil {
		return nil, err
	}

	return []http.Handler{authServer.Handler(), a.Handler(), b.Handler(), echosink.New().Handler()}, nil
}

// target describes the world as a target file. It names environment variables, never secrets.
func target(name, asURL, rsAURL, rsBURL string) *config.Target {
	depth := maxActDepth
	return &config.Target{
		Name:    fixtureLabel + name,
		Version: version,
		Kind:    config.KindAuthorizationServer,
		AuthorizationServer: config.AuthorizationServer{
			Issuer:                asURL,
			TokenEndpoint:         asURL + goodas.PathToken,
			IntrospectionEndpoint: asURL + goodas.PathIntrospect,
			RevocationEndpoint:    asURL + goodas.PathRevoke,
			JWKSURI:               asURL + goodas.PathJWKS,
		},
		Clients: map[string]config.Client{
			"agent_a":     {ID: idAgentA, SecretEnv: envAgentA},
			"agent_b":     {ID: idAgentB, SecretEnv: envAgentB},
			"short_lived": {ID: idShort, SecretEnv: envShort},
		},
		Users: map[string]config.User{
			"user_1": {Username: userName, PasswordEnv: envUser},
		},
		ResourceServers: map[string]config.ResourceServer{
			"rs_a": {URL: rsAURL, Audience: rsAURL},
			"rs_b": {URL: rsBURL, Audience: rsBURL},
		},
		Capabilities: config.Capabilities{
			ActorToken:    true,
			ResourceParam: true,
			MayAct:        true,
			Introspection: true,
			Revocation:    true,
			MaxActDepth:   &depth,
		},
	}
}
