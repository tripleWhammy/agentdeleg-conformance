package adversarial_test

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
	"github.com/tripleWhammy/agentdeleg-conformance/profiles/adversarial"
	"github.com/tripleWhammy/agentdeleg-conformance/tests/go/selftest"
)

// recorder measures every request that passed the safety caps.
type recorder struct {
	base http.RoundTripper

	mu       sync.Mutex
	requests int
	maxBody  int
	maxDepth int
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	depth := 0
	if form, err := url.ParseQuery(string(body)); err == nil {
		for _, name := range []string{"subject_token", "actor_token"} {
			for _, tok := range form[name] {
				if _, claims, err := jwtutil.Parse(tok); err == nil {
					if d := jwtutil.ActDepth(claims); d > depth {
						depth = d
					}
				}
			}
		}
	}
	r.mu.Lock()
	r.requests++
	if len(body) > r.maxBody {
		r.maxBody = len(body)
	}
	if depth > r.maxDepth {
		r.maxDepth = depth
	}
	r.mu.Unlock()
	return r.base.RoundTrip(req)
}

// ADC-AC-14: no request over 64 KiB, no act chain deeper than 16, at most 200 requests.
func TestO8AC14_TheProfileStaysInsideTheCaps(t *testing.T) {
	deep := 40
	cases := map[string]func(*config.Target){
		"declared limit 4":       nil,
		"no declared limit":      func(tg *config.Target) { tg.Capabilities.MaxActDepth = nil },
		"declared limit over 16": func(tg *config.Target) { tg.Capabilities.MaxActDepth = &deep },
	}
	for name, edit := range cases {
		name, edit := name, edit
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := &recorder{}
			results := selftest.Run(t, profile, adversarial.Tests(), selftest.Options{
				Target: edit,
				Wrap: func(base http.RoundTripper) http.RoundTripper {
					rec.base = base
					return rec
				},
			})
			if len(results) != 10 {
				t.Fatalf("%d results, want 10", len(results))
			}
			for _, r := range results {
				if r.Status != catalog.Pass {
					t.Errorf("%s: %q (observed %q), want pass", r.ID, r.Status, r.Observed)
				}
			}
			rec.mu.Lock()
			defer rec.mu.Unlock()
			if rec.requests == 0 || rec.requests > safety.MaxRequestsPerProfile {
				t.Errorf("%d requests, want 1 to %d", rec.requests, safety.MaxRequestsPerProfile)
			}
			if rec.maxBody > safety.MaxBodyBytes {
				t.Errorf("a request body of %d bytes exceeds the cap of %d", rec.maxBody, safety.MaxBodyBytes)
			}
			if rec.maxBody != safety.MaxBodyBytes {
				t.Errorf("largest body %d bytes: ADV-14 must send exactly %d", rec.maxBody, safety.MaxBodyBytes)
			}
			if rec.maxDepth > safety.MaxActDepth {
				t.Errorf("an act chain of depth %d exceeds the cap of %d", rec.maxDepth, safety.MaxActDepth)
			}
			if rec.maxDepth < 4 {
				t.Errorf("deepest act chain sent is %d: ADV-10 must build the chain up to the fixture's limit of 4", rec.maxDepth)
			}
		})
	}
}
