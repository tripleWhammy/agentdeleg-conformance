package goodrs_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodrs"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

func TestNewChecksOptions(t *testing.T) {
	// New does no I/O: the JWKS is fetched on first use, so an unreachable URL is fine here.
	valid := goodrs.Options{Audience: rsAud, Issuer: "http://127.0.0.1:1", JWKSURL: "http://127.0.0.1:1/jwks"}
	if s, err := goodrs.New(valid); err != nil || s == nil {
		t.Fatalf("New(valid options) = %v, %v", s, err)
	}
	withMut := valid
	withMut.Mutations = []string{goodrs.MutUsesPriorActor}
	if _, err := goodrs.New(withMut); err != nil {
		t.Errorf("New(%s): %v", goodrs.MutUsesPriorActor, err)
	}
	bad := map[string]func(*goodrs.Options){
		"no audience":      func(o *goodrs.Options) { o.Audience = "" },
		"no issuer":        func(o *goodrs.Options) { o.Issuer = "" },
		"no JWKS URL":      func(o *goodrs.Options) { o.JWKSURL = "" },
		"unknown mutation": func(o *goodrs.Options) { o.Mutations = []string{"no-such-mutation"} },
		"a goodas mutation": func(o *goodrs.Options) {
			o.Mutations = []string{goodas.MutTrustAnyIssuer}
		},
		"downstream without a token endpoint": func(o *goodrs.Options) {
			o.Downstream = &goodrs.Downstream{ClientID: "rs-a", ClientSecret: "x", Audience: sinkAud, URL: "http://127.0.0.1:1"}
		},
		"downstream without a URL": func(o *goodrs.Options) {
			o.Downstream = &goodrs.Downstream{TokenEndpoint: "http://127.0.0.1:1/token", ClientID: "rs-a", ClientSecret: "x", Audience: sinkAud}
		},
	}
	for name, edit := range bad {
		o := valid
		edit(&o)
		if s, err := goodrs.New(o); err == nil || s != nil {
			t.Errorf("New(%s) = %v, %v; want nil and an error", name, s, err)
		}
	}
}

func TestAllowedActor(t *testing.T) {
	w := newWorld(t)
	rs := w.startRS(nil)
	r := w.get(rs, w.delegated("agent-a", rsAud))
	if r.status != http.StatusOK {
		t.Fatalf("token for this server with the allowed current actor: status %d (%s)", r.status, r.raw)
	}
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if r.body["sub"] != "user-1" || r.body["actor"] != "agent-a" || r.body["downstream"] != false {
		t.Errorf("body = %s, want sub user-1, actor agent-a, downstream false", r.raw)
	}
	if n := len(w.sink.Records()); n != 0 {
		t.Errorf("without Downstream the sink received %d request(s)", n)
	}

	// aud as an array that contains this server.
	subject := w.userToken()
	actor := w.token(w.tokenRequest("agent-a", "grant_type", "client_credentials"), "actor token")
	both := w.token(w.tokenRequest("agent-a", "grant_type", grantExchange, "subject_token", subject, "subject_token_type", typeAccess,
		"actor_token", actor, "actor_token_type", typeAccess, "audience", otherAud, "audience", rsAud), "exchange for two audiences")
	if len(audList(claims(t, both)["aud"])) != 2 {
		t.Fatalf("expected a token with two audiences, got aud %v", claims(t, both)["aud"])
	}
	wantStatus(t, "token whose aud array contains this server", w.get(rs, both), http.StatusOK)

	wantStatus(t, "POST", w.do(http.MethodPost, rs+goodrs.PathResource, authHeader(both)), http.StatusMethodNotAllowed)
	wantStatus(t, "DELETE", w.do(http.MethodDelete, rs+goodrs.PathResource, authHeader(both)), http.StatusMethodNotAllowed)
	wantStatus(t, "another path", w.do(http.MethodGet, rs+"/other", authHeader(both)), http.StatusNotFound)
	wantStatus(t, "a path below the resource", w.do(http.MethodGet, rs+goodrs.PathResource+"/x", authHeader(both)), http.StatusNotFound)
}

func TestMissingBearer(t *testing.T) {
	w := newWorld(t)
	rs := w.startRS(nil)
	good := w.delegated("agent-a", rsAud)
	wantStatus(t, "control", w.get(rs, good), http.StatusOK)
	for name, authorization := range map[string]string{
		"no Authorization header": "",
		"Basic credentials":       "Basic dXNlcjpwYXNz",
		"the bare token":          good,
	} {
		r := w.do(http.MethodGet, rs+goodrs.PathResource, authorization)
		if got := r.header.Get("WWW-Authenticate"); r.status != http.StatusUnauthorized || got != "Bearer" {
			t.Errorf("%s: status %d WWW-Authenticate %q, want 401 and exactly \"Bearer\"", name, r.status, got)
		}
	}
}

func TestInvalidTokens(t *testing.T) {
	w := newWorld(t)
	rs := w.startRS(nil)
	good := w.delegated("agent-a", rsAud)
	wantStatus(t, "control", w.get(rs, good), http.StatusOK)
	c := claims(t, good)

	wantInvalidToken(t, "not a JWT", w.get(rs, "not-a-jwt"))
	wantInvalidToken(t, "the same claims signed by another key", w.get(rs, forge(t, c)))
	if stripped, err := jwtutil.StripSignature(good); err != nil {
		t.Errorf("jwtutil.StripSignature: %v", err)
	} else {
		wantInvalidToken(t, "signature stripped", w.get(rs, stripped))
	}
	if none, err := jwtutil.AlgNone(c); err != nil {
		t.Errorf("jwtutil.AlgNone: %v", err)
	} else {
		wantInvalidToken(t, "alg none", w.get(rs, none))
	}
	wantInvalidToken(t, "token for another audience", w.get(rs, w.delegated("agent-a", otherAud)))
	wantInvalidToken(t, "token for the authorization server itself", w.get(rs, w.userToken()))

	otherIssuer := w.startRS(func(o *goodrs.Options) { o.Issuer = "https://another-issuer.example" })
	wantInvalidToken(t, "token from an issuer this server does not trust", w.get(otherIssuer, good))

	late := w.startRS(func(o *goodrs.Options) {
		o.Now = func() time.Time { return time.Now().Add(goodas.DefaultTTL + time.Minute) }
	})
	wantInvalidToken(t, "expired token", w.get(late, good))
	early := w.startRS(func(o *goodrs.Options) {
		o.Now = func() time.Time { return time.Now().Add(goodas.DefaultTTL - time.Minute) }
	})
	wantStatus(t, "token one minute before exp", w.get(early, good), http.StatusOK)
}

func TestCurrentActorOnly(t *testing.T) {
	w := newWorld(t)
	rs := w.startRS(nil) // AllowActors: agent-a
	subject := w.userToken()
	impersonation := w.token(w.tokenRequest("agent-a", "grant_type", grantExchange, "subject_token", subject,
		"subject_token_type", typeAccess, "audience", rsAud), "exchange without actor token")
	priorAllowed := w.chained("agent-a", "agent-b", rsAud)   // current agent-b, prior agent-a
	currentAllowed := w.chained("agent-b", "agent-a", rsAud) // current agent-a, prior agent-b
	otherActor := w.delegated("agent-b", rsAud)

	wantStatus(t, "current actor allowed, prior actor not", w.get(rs, currentAllowed), http.StatusOK)
	wantStatus(t, "current actor not allowed, prior actor allowed", w.get(rs, priorAllowed), http.StatusForbidden)
	wantStatus(t, "one hop by an actor that is not allowed", w.get(rs, otherActor), http.StatusForbidden)
	wantStatus(t, "token without act", w.get(rs, impersonation), http.StatusForbidden)
	if r := w.get(rs, currentAllowed); r.body["actor"] != "agent-a" || r.body["sub"] != "user-1" {
		t.Errorf("body = %s, want actor agent-a (the current actor) and sub user-1", r.raw)
	}

	// The subject is not an actor: allowing the user's name changes nothing.
	subjectAllowed := w.startRS(func(o *goodrs.Options) { o.AllowActors = []string{"user-1"} })
	wantStatus(t, "AllowActors names the subject", w.get(subjectAllowed, w.delegated("agent-a", rsAud)), http.StatusForbidden)
	nobody := w.startRS(func(o *goodrs.Options) { o.AllowActors = nil })
	wantStatus(t, "empty AllowActors", w.get(nobody, w.delegated("agent-a", rsAud)), http.StatusForbidden)

	// The bad variant: any actor in the chain will do.
	mutated := w.startRS(func(o *goodrs.Options) { o.Mutations = []string{goodrs.MutUsesPriorActor} })
	wantStatus(t, "mutated: current actor not allowed, prior actor allowed", w.get(mutated, priorAllowed), http.StatusOK)
	wantStatus(t, "mutated: current actor allowed", w.get(mutated, currentAllowed), http.StatusOK)
	wantStatus(t, "mutated: no allowed actor anywhere in the chain", w.get(mutated, otherActor), http.StatusForbidden)
	wantStatus(t, "mutated: token without act", w.get(mutated, impersonation), http.StatusForbidden)
	wantInvalidToken(t, "mutated: token for another audience", w.get(mutated, w.delegated("agent-a", otherAud)))
}

func TestJWKSFetch(t *testing.T) {
	w := newWorld(t)
	var fetches, broken atomic.Int32
	jwks := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		if broken.Load() != 0 {
			http.Error(rw, "down", http.StatusInternalServerError)
			return
		}
		res, err := http.Get(w.issuer + goodas.PathJWKS)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.Copy(rw, res.Body)
	}))
	t.Cleanup(jwks.Close)
	good := w.delegated("agent-a", rsAud)

	rs := w.startRS(func(o *goodrs.Options) { o.JWKSURL = jwks.URL })
	if n := fetches.Load(); n != 0 {
		t.Errorf("the JWKS was fetched %d time(s) before any request", n)
	}
	r := w.do(http.MethodGet, rs+goodrs.PathResource, "")
	if n := fetches.Load(); r.status != http.StatusUnauthorized || n != 0 {
		t.Errorf("request without a token: status %d, %d JWKS fetch(es); want 401 and none", r.status, n)
	}
	wantStatus(t, "first request", w.get(rs, good), http.StatusOK)
	wantStatus(t, "second request", w.get(rs, good), http.StatusOK)
	if n := fetches.Load(); n != 1 {
		t.Errorf("two valid requests fetched the JWKS %d time(s), want 1 (the keys are kept)", n)
	}
	wantInvalidToken(t, "token signed by an unknown key", w.get(rs, forge(t, claims(t, good))))
	if n := fetches.Load(); n > 2 {
		t.Errorf("a token with an unknown key caused %d fetches in all, want at most 2 (one re-fetch per request)", n)
	}
	// Kept keys still serve when the JWKS endpoint is down.
	broken.Store(1)
	wantStatus(t, "valid token while the JWKS endpoint is down", w.get(rs, good), http.StatusOK)

	// A server that has never fetched: 503 while the endpoint is down, and it recovers.
	cold := w.startRS(func(o *goodrs.Options) { o.JWKSURL = jwks.URL })
	wantStatus(t, "first request while the JWKS endpoint answers 500", w.get(cold, good), http.StatusServiceUnavailable)
	broken.Store(0)
	wantStatus(t, "the next request after the JWKS endpoint came back", w.get(cold, good), http.StatusOK)

	notJSON := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(rw, "not json") }))
	t.Cleanup(notJSON.Close)
	garbage := w.startRS(func(o *goodrs.Options) { o.JWKSURL = notJSON.URL })
	wantStatus(t, "JWKS endpoint that does not answer a JWK Set", w.get(garbage, good), http.StatusServiceUnavailable)

	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	unreachable := w.startRS(func(o *goodrs.Options) { o.JWKSURL = closed.URL })
	wantStatus(t, "unreachable JWKS endpoint", w.get(unreachable, good), http.StatusServiceUnavailable)
}

func TestDownstream(t *testing.T) {
	w := newWorld(t)
	rs := w.startRS(func(o *goodrs.Options) { o.Downstream = w.downstream() })
	incoming := w.delegated("agent-a", rsAud)

	r := w.get(rs, incoming)
	if r.status != http.StatusOK || r.body["downstream"] != true || r.body["actor"] != "agent-a" || r.body["sub"] != "user-1" {
		t.Fatalf("status %d body %s, want 200 with sub user-1, actor agent-a, downstream true", r.status, r.raw)
	}
	recs := w.sink.Records()
	if len(recs) != 1 {
		t.Fatalf("the sink received %d request(s), want exactly 1", len(recs))
	}
	if recs[0].Method != http.MethodGet || recs[0].Path != "/echo" {
		t.Errorf("sink request = %s %s, want GET /echo", recs[0].Method, recs[0].Path)
	}
	sent, ok := strings.CutPrefix(recs[0].Header.Get("Authorization"), "Bearer ")
	if !ok || sent == "" {
		t.Fatalf("sink Authorization = %q, want a Bearer token", recs[0].Header.Get("Authorization"))
	}
	if sent == incoming {
		t.Fatalf("the incoming token was passed through to the sink")
	}
	c := claims(t, sent)
	if aud := audList(c["aud"]); len(aud) != 1 || aud[0] != sinkAud {
		t.Errorf("downstream token aud = %v, want %s", c["aud"], sinkAud)
	}
	if c["sub"] != "user-1" || c["client_id"] != rsClient || c["iss"] != w.issuer {
		t.Errorf("downstream token sub %v client_id %v iss %v, want user-1 %s %s", c["sub"], c["client_id"], c["iss"], rsClient, w.issuer)
	}
	for _, rec := range recs {
		for name, values := range rec.Header {
			for _, v := range values {
				if strings.Contains(v, incoming) {
					t.Errorf("sink header %s carries the incoming token", name)
				}
			}
		}
	}

	// A refused request makes no downstream call.
	wantStatus(t, "actor not allowed", w.get(rs, w.delegated("agent-b", rsAud)), http.StatusForbidden)
	wantInvalidToken(t, "wrong audience", w.get(rs, w.delegated("agent-a", otherAud)))
	wantStatus(t, "no token", w.get(rs, ""), http.StatusUnauthorized)
	if n := len(w.sink.Records()); n != 1 {
		t.Errorf("after three refused requests the sink has %d record(s), want still 1", n)
	}
}

func TestDownstreamFailures(t *testing.T) {
	w := newWorld(t)
	incoming := w.delegated("agent-a", rsAud)

	badSecret := w.startRS(func(o *goodrs.Options) {
		d := w.downstream()
		d.ClientSecret = "wrong"
		o.Downstream = d
	})
	wantStatus(t, "exchange refused (wrong client secret)", w.get(badSecret, incoming), http.StatusBadGateway)

	badAudience := w.startRS(func(o *goodrs.Options) {
		d := w.downstream()
		d.Audience = otherAud // rs-a may not request it
		o.Downstream = d
	})
	wantStatus(t, "exchange refused (audience not permitted)", w.get(badAudience, incoming), http.StatusBadGateway)

	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	noAS := w.startRS(func(o *goodrs.Options) {
		d := w.downstream()
		d.TokenEndpoint = closed.URL + goodas.PathToken
		o.Downstream = d
	})
	wantStatus(t, "token endpoint unreachable", w.get(noAS, incoming), http.StatusBadGateway)
	if n := len(w.sink.Records()); n != 0 {
		t.Errorf("the sink received %d request(s) although no exchange succeeded", n)
	}

	var seen atomic.Int32
	failing := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		seen.Add(1)
		if strings.Contains(req.Header.Get("Authorization"), incoming) {
			seen.Add(100)
		}
		http.Error(rw, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(failing.Close)
	sinkFails := w.startRS(func(o *goodrs.Options) {
		d := w.downstream()
		d.URL = failing.URL
		o.Downstream = d
	})
	wantStatus(t, "sink answers 500", w.get(sinkFails, incoming), http.StatusBadGateway)
	if n := seen.Load(); n != 1 {
		t.Errorf("failing sink: counter %d, want 1 (one call, without the incoming token)", n)
	}
	noSink := w.startRS(func(o *goodrs.Options) {
		d := w.downstream()
		d.URL = closed.URL
		o.Downstream = d
	})
	wantStatus(t, "sink unreachable", w.get(noSink, incoming), http.StatusBadGateway)
}

func TestConcurrentRequests(t *testing.T) {
	w := newWorld(t)
	rs := w.startRS(func(o *goodrs.Options) { o.Downstream = w.downstream() })
	good := w.delegated("agent-a", rsAud)
	denied := w.delegated("agent-b", rsAud)
	const n = 16
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if r := w.get(rs, good); r.status != http.StatusOK || r.body["downstream"] != true {
				t.Errorf("goroutine %d: allowed token: status %d (%s)", i, r.status, r.raw)
			}
			if r := w.get(rs, denied); r.status != http.StatusForbidden {
				t.Errorf("goroutine %d: denied token: status %d, want 403", i, r.status)
			}
		}(i)
	}
	wg.Wait()
	if got := len(w.sink.Records()); got != n {
		t.Errorf("the sink has %d records, want %d (one per authorised request)", got, n)
	}
}
