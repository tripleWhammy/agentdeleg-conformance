package runner_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

const tokenURL = "http://127.0.0.1:1/token"

func target(mod func(*config.Target)) *config.Target {
	depth := 4
	t := &config.Target{
		Name:    "unit",
		Version: "1",
		Kind:    config.KindAuthorizationServer,
		AuthorizationServer: config.AuthorizationServer{
			Issuer:                "http://127.0.0.1:1",
			TokenEndpoint:         tokenURL,
			IntrospectionEndpoint: "http://127.0.0.1:1/introspect",
			RevocationEndpoint:    "http://127.0.0.1:1/revoke",
		},
		Clients: map[string]config.Client{
			"agent_a":     {ID: "agent-a", SecretEnv: "ADC_AGENT_A_SECRET"},
			"agent_b":     {ID: "agent-b", SecretEnv: "ADC_AGENT_B_SECRET"},
			"short_lived": {ID: "adc-short", SecretEnv: "ADC_SHORT_LIVED_SECRET"},
		},
		Users: map[string]config.User{"user_1": {Username: "user-1", PasswordEnv: "ADC_USER_1_PASSWORD"}},
		ResourceServers: map[string]config.ResourceServer{
			"rs_a": {URL: "http://127.0.0.1:2", Audience: "http://127.0.0.1:2"},
			"rs_b": {URL: "http://127.0.0.1:3", Audience: "http://127.0.0.1:3"},
		},
		Capabilities: config.Capabilities{
			ActorToken: true, ResourceParam: true, MayAct: true, Introspection: true, Revocation: true,
			MaxActDepth: &depth,
		},
	}
	if mod != nil {
		mod(t)
	}
	return t
}

type runFunc = func(ctx context.Context, env *runner.Env) runner.Verdict

// testsFor builds one fake test per catalogue entry of the profiles.
func testsFor(t *testing.T, profiles []string, run func(id string) runFunc) []runner.Test {
	t.Helper()
	var ts []runner.Test
	for _, p := range profiles {
		for _, e := range catalog.ByProfile(p) {
			ts = append(ts, runner.Test{ID: e.ID, Run: run(e.ID)})
		}
	}
	if len(ts) == 0 {
		t.Fatalf("the catalogue has no entries for %v", profiles)
	}
	return ts
}

func verdict(v runner.Verdict) func(string) runFunc {
	return func(string) runFunc {
		return func(context.Context, *runner.Env) runner.Verdict { return v }
	}
}

// recorder notes which tests ran, in order.
type recorder struct {
	mu  sync.Mutex
	ids []string
}

func (r *recorder) run(v runner.Verdict) func(string) runFunc {
	return func(id string) runFunc {
		return func(context.Context, *runner.Env) runner.Verdict {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.ids = append(r.ids, id)
			return v
		}
	}
}

func (r *recorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ids...)
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func response(status int, body string, header ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// oneGet is a fake test that sends one request and passes when it gets an answer.
func oneGet(string) runFunc {
	return func(ctx context.Context, env *runner.Env) runner.Verdict {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.Target.AuthorizationServer.TokenEndpoint, nil)
		if err != nil {
			return runner.Verdict{Err: err}
		}
		res, err := env.HTTP.Do(req)
		if err != nil {
			return runner.Verdict{Err: err}
		}
		return runner.Verdict{OK: res.Status == http.StatusOK, Observed: http.StatusText(res.Status)}
	}
}

func execute(t *testing.T, o runner.Options) *runner.Outcome {
	t.Helper()
	out, err := runner.Execute(context.Background(), o)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out == nil {
		t.Fatal("Execute returned no outcome and no error")
	}
	return out
}

func statuses(results []report.Result) map[string]catalog.Status {
	m := make(map[string]catalog.Status, len(results))
	for _, r := range results {
		m[r.ID] = r.Status
	}
	return m
}

func ids(results []report.Result) []string {
	out := make([]string, 0, len(results))
	for _, r := range results {
		out = append(out, r.ID)
	}
	return out
}

func find(t *testing.T, results []report.Result, id string) report.Result {
	t.Helper()
	for _, r := range results {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no result for %s in %v", id, ids(results))
	return report.Result{}
}

func mustFails(results []report.Result) int {
	n := 0
	for _, r := range results {
		if r.Level == catalog.Must && r.Status == catalog.Fail {
			n++
		}
	}
	return n
}
