// Package runner executes catalogue tests against one target and maps what they see to statuses.
package runner

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
)

// Exit codes of adc.
const (
	ExitOK          = 0 // no MUST failure
	ExitMustFail    = 1 // at least one MUST failure
	ExitUsage       = 2 // usage or config error
	ExitRefused     = 3 // safety refusal, no network call made
	ExitUnreachable = 4 // every test errored
)

// Limits of Client.
const (
	DefaultTimeout   = 10 * time.Second // per attempt
	MaxResponseBytes = 1 << 20          // largest response body read
	MaxRetryAfter    = 5 * time.Second  // longest Retry-After the client waits for
)

// Errors a Client returns; a test passes them on in Verdict.Err.
var (
	ErrNetwork          = errors.New("runner: network failure after one retry")
	ErrUnavailable      = errors.New("runner: target answered 429 or 503 twice")
	ErrResponseTooLarge = errors.New("runner: response body larger than 1 MiB")
)

// Verdict is what one test saw.
type Verdict struct {
	OK       bool   // the target did the catalogue's "pass when" behaviour
	Observed string // what the target did, in a few words
	Err      error  // set when the test could not be judged; OK is then ignored
}

// Env is what a test may use.
type Env struct {
	Target  *config.Target
	Secrets map[string]string // environment variable name to value, from Target.Secrets
	HTTP    *Client
}

// Test is the executable half of one catalogue entry.
type Test struct {
	ID  string
	Run func(ctx context.Context, env *Env) Verdict
}

// Response is a fully read HTTP response.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Client sends a test's requests: one retry, a timeout, a response size cap, and the evidence.
type Client struct {
	Transport http.RoundTripper   // nil means http.DefaultTransport
	Timeout   time.Duration       // per attempt; 0 means DefaultTimeout
	Sleep     func(time.Duration) // nil means time.Sleep

	mu       sync.Mutex
	evidence *report.Evidence
}

// Do sends req and reads the whole response.
func (c *Client) Do(req *http.Request) (*Response, error) { return c.do(req) }

// Evidence returns the last request sent and the retries so far, or nil before any request.
func (c *Client) Evidence() *report.Evidence { return c.evidenceCopy() }

// Options configure one run.
type Options struct {
	Target    *config.Target
	Secrets   map[string]string
	Profiles  []string          // empty means all four
	Tests     []Test            // one per catalogue entry of the selected profiles
	Transport http.RoundTripper // usually a *safety.Transport; nil means http.DefaultTransport
	Timeout   time.Duration     // per request attempt; 0 means DefaultTimeout
}

// Outcome is a finished run.
type Outcome struct {
	Profiles []string // the profiles that ran, in catalogue order
	Results  []report.Result
}

// Execute runs the selected profiles in catalogue order.
func Execute(ctx context.Context, o Options) (*Outcome, error) { return execute(ctx, o) }

// ExitCode maps results to adc's exit code: ExitOK, ExitMustFail or ExitUnreachable.
func ExitCode(results []report.Result) int { return exitCode(results) }
