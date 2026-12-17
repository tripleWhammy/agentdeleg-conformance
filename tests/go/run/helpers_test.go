package run_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/cli"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

const (
	publicHost = "as.adc-test.example"
	publicAddr = "203.0.113.10" // TEST-NET-3: not loopback, not private, never routed
)

// The secrets are made up for each test run: nothing secret-shaped is written in this file.
var (
	secretA   = madeUp("client")
	password1 = madeUp("user")
	env       = map[string]string{
		"ADC_AGENT_A_SECRET":     secretA,
		"ADC_AGENT_B_SECRET":     madeUp("client"),
		"ADC_SHORT_LIVED_SECRET": madeUp("client"),
		"ADC_USER_1_PASSWORD":    password1,
	}
)

func madeUp(kind string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return kind + "-" + hex.EncodeToString(b)
}

func getenv(k string) string { return env[k] }

const targetYAML = `name: unit-target
version: "1.0"
kind: authorization_server
authorization_server:
  issuer: http://HOST:8080
  token_endpoint: http://HOST:8080/token
  introspection_endpoint: http://HOST:8080/introspect
  revocation_endpoint: http://HOST:8080/revoke
  jwks_uri: http://HOST:8080/jwks
clients:
  agent_a: {id: agent-a, secret_env: ADC_AGENT_A_SECRET}
  agent_b: {id: agent-b, secret_env: ADC_AGENT_B_SECRET}
  short_lived: {id: adc-short, secret_env: ADC_SHORT_LIVED_SECRET}
users:
  user_1: {username: user-1, password_env: ADC_USER_1_PASSWORD}
resource_servers:
  rs_a: {url: "http://HOST:9001", audience: "http://HOST:9001"}
  rs_b: {url: "http://HOST:9002", audience: "http://HOST:9002"}
capabilities:
  actor_token: true
  resource_param: true
  may_act: true
  introspection: true
  revocation: true
  max_act_depth: 4
authorized_targets: [AUTHORIZED]
`

// writeTarget writes a target file for host and returns its path.
func writeTarget(t *testing.T, host, authorized string, edit func(string) string) string {
	t.Helper()
	text := strings.ReplaceAll(targetYAML, "HOST", host)
	text = strings.ReplaceAll(text, "AUTHORIZED", authorized)
	if edit != nil {
		text = edit(text)
	}
	path := filepath.Join(t.TempDir(), "target.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// resolver answers from a table and counts lookups.
type resolver struct {
	table map[string]string
	calls atomic.Int32
}

func (r *resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	if a, ok := r.table[host]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, errors.New("no such host")
}

// transport counts requests and answers them itself: nothing leaves the process.
type transport struct {
	mu    sync.Mutex
	urls  []string
	fail  bool
	reply string
}

func (tr *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.urls = append(tr.urls, req.URL.String())
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	if tr.fail {
		return nil, errors.New("connection refused")
	}
	body := tr.reply
	if body == "" {
		body = "{}"
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func (tr *transport) count() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return len(tr.urls)
}

type runFunc = func(ctx context.Context, env *runner.Env) runner.Verdict

// fakeTests gives every catalogue entry a test built by run.
func fakeTests(t *testing.T, run func(id string) runFunc) []runner.Test {
	t.Helper()
	var ts []runner.Test
	for _, e := range catalog.All() {
		ts = append(ts, runner.Test{ID: e.ID, Run: run(e.ID)})
	}
	if len(ts) != 30 {
		t.Fatalf("the catalogue has %d entries, want 30", len(ts))
	}
	return ts
}

func passing(string) runFunc {
	return func(context.Context, *runner.Env) runner.Verdict {
		return runner.Verdict{OK: true, Observed: "as expected"}
	}
}

// posting sends one form request to the token endpoint and passes on any answer.
func posting(form url.Values, observed string) func(string) runFunc {
	return func(string) runFunc {
		return func(ctx context.Context, env *runner.Env) runner.Verdict {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, env.Target.AuthorizationServer.TokenEndpoint, strings.NewReader(form.Encode()))
			if err != nil {
				return runner.Verdict{Err: err}
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if _, err := env.HTTP.Do(req); err != nil {
				return runner.Verdict{Err: err}
			}
			return runner.Verdict{OK: true, Observed: observed}
		}
	}
}

type result struct {
	code           int
	stdout, stderr string
}

var fixedNow = time.Date(2027, 5, 10, 10, 0, 0, 0, time.FixedZone("CEST", 2*3600))

func adc(d cli.Deps, args ...string) result {
	var out, errb bytes.Buffer
	if d.Getenv == nil {
		d.Getenv = getenv
	}
	if d.Now == nil {
		d.Now = func() time.Time { return fixedNow }
	}
	code := cli.Main(args, &out, &errb, d)
	return result{code, out.String(), errb.String()}
}

func readDoc(t *testing.T, dir string) *report.Document {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil {
		t.Fatalf("results.json: %v", err)
	}
	doc, err := report.Parse(data)
	if err != nil {
		t.Fatalf("results.json does not parse: %v", err)
	}
	return doc
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("output directory: %v", err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func absent(t *testing.T, dir string) {
	t.Helper()
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		t.Errorf("%s has %d entries, want nothing written", dir, len(entries))
	}
}
