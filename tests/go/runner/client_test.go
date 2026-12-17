package runner_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

func form(t *testing.T, v url.Values) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(v.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func TestClientRecordsTheFormAsEvidence(t *testing.T) {
	var bodies []string
	c := &runner.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		return response(400, `{"error":"invalid_request"}`, "Content-Type", "application/json"), nil
	})}
	if ev := c.Evidence(); ev != nil {
		t.Errorf("evidence before any request = %+v, want nil", ev)
	}
	v := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "scope": {"read write"}}
	res, err := c.Do(form(t, v))
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if res.Status != 400 || string(res.Body) != `{"error":"invalid_request"}` || res.Header.Get("Content-Type") != "application/json" {
		t.Errorf("response = %d %q %v", res.Status, res.Body, res.Header)
	}
	ev := c.Evidence()
	if ev == nil || ev.Request != v.Encode() || ev.ResponseStatus != 400 || ev.Retries != 0 {
		t.Errorf("evidence = %+v, want the form body, 400, 0 retries", ev)
	}
	if len(bodies) != 1 || bodies[0] != v.Encode() {
		t.Errorf("the transport received %q", bodies)
	}

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/jwks?x=1", nil)
	if _, err := c.Do(req); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if ev := c.Evidence(); ev == nil || ev.Request != "GET http://127.0.0.1:1/jwks?x=1" {
		t.Errorf("evidence for a GET = %+v, want %q", ev, "GET http://127.0.0.1:1/jwks?x=1")
	}
	ev.Request = "changed by the caller"
	if again := c.Evidence(); again == nil || again.Request == "changed by the caller" {
		t.Errorf("Evidence must return a copy")
	}
}

func TestClientRetriesANetworkFailureOnceAndResendsTheBody(t *testing.T) {
	var calls atomic.Int32
	var second string
	c := &runner.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		if calls.Add(1) == 1 {
			return nil, errors.New("broken pipe")
		}
		second = string(b)
		return response(200, "{}"), nil
	})}
	v := url.Values{"grant_type": {"password"}}
	res, err := c.Do(form(t, v))
	if err != nil || res == nil || res.Status != 200 {
		t.Fatalf("Do = %+v, %v; want 200 after one retry", res, err)
	}
	if calls.Load() != 2 || second != v.Encode() {
		t.Errorf("%d attempts, retry body %q; want 2 attempts and the full body again", calls.Load(), second)
	}
	if ev := c.Evidence(); ev == nil || ev.Retries != 1 || ev.ResponseStatus != 200 {
		t.Errorf("evidence = %+v, want retries=1 status=200", ev)
	}
	if _, err := c.Do(form(t, v)); err != nil {
		t.Fatal(err)
	}
	if ev := c.Evidence(); ev == nil || ev.Retries != 1 {
		t.Errorf("retries after a clean second request = %+v, want the running total 1", ev)
	}
}

func TestClientGivesUpAfterTheSecondNetworkFailure(t *testing.T) {
	var calls atomic.Int32
	cause := errors.New("no route to host")
	c := &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, cause
	})}
	res, err := c.Do(form(t, url.Values{"a": {"b"}}))
	if !errors.Is(err, runner.ErrNetwork) || res != nil {
		t.Fatalf("Do = %+v, %v; want ErrNetwork", res, err)
	}
	if calls.Load() != 2 {
		t.Errorf("%d attempts, want exactly 2", calls.Load())
	}
	if ev := c.Evidence(); ev == nil || ev.Retries != 1 || ev.ResponseStatus != 0 {
		t.Errorf("evidence = %+v, want retries=1 and status 0", ev)
	}
}

func TestClientTreats429And503AsUnavailable(t *testing.T) {
	for _, status := range []int{429, 503} {
		var calls atomic.Int32
		var slept []time.Duration
		c := &runner.Client{
			Sleep: func(d time.Duration) { slept = append(slept, d) },
			Transport: rtFunc(func(*http.Request) (*http.Response, error) {
				if calls.Add(1) == 1 {
					return response(status, "slow down", "Retry-After", "2"), nil
				}
				return response(200, "{}"), nil
			}),
		}
		res, err := c.Do(form(t, url.Values{"a": {"b"}}))
		if err != nil || res == nil || res.Status != 200 {
			t.Fatalf("%d then 200: Do = %+v, %v", status, res, err)
		}
		if len(slept) != 1 || slept[0] != 2*time.Second {
			t.Errorf("%d with Retry-After 2: slept %v, want [2s]", status, slept)
		}
		if ev := c.Evidence(); ev == nil || ev.Retries != 1 {
			t.Errorf("%d: evidence %+v, want retries=1", status, ev)
		}

		calls.Store(0)
		slept = nil
		c = &runner.Client{
			Sleep: func(d time.Duration) { slept = append(slept, d) },
			Transport: rtFunc(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return response(status, "slow down", "Retry-After", "3600"), nil
			}),
		}
		res, err = c.Do(form(t, url.Values{"a": {"b"}}))
		if !errors.Is(err, runner.ErrUnavailable) || res != nil {
			t.Fatalf("%d twice: Do = %+v, %v; want ErrUnavailable", status, res, err)
		}
		if calls.Load() != 2 {
			t.Errorf("%d twice: %d attempts, want 2", status, calls.Load())
		}
		if len(slept) != 0 {
			t.Errorf("%d with Retry-After 3600: slept %v, want no wait beyond the cap", status, slept)
		}
		if ev := c.Evidence(); ev == nil || ev.ResponseStatus != status {
			t.Errorf("%d twice: evidence %+v, want the last status", status, ev)
		}
	}
}

func TestClientDoesNotRetryCapsOrOversizedAnswers(t *testing.T) {
	for _, capErr := range []error{safety.ErrBodyTooLarge, safety.ErrBudgetExceeded} {
		var calls atomic.Int32
		c := &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, capErr
		})}
		_, err := c.Do(form(t, url.Values{"a": {"b"}}))
		if !errors.Is(err, capErr) || errors.Is(err, runner.ErrNetwork) {
			t.Errorf("Do = %v, want %v unchanged", err, capErr)
		}
		if calls.Load() != 1 {
			t.Errorf("%v: %d attempts, want 1 (a cap is not retried)", capErr, calls.Load())
		}
	}

	var calls atomic.Int32
	c := &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return response(200, strings.Repeat("x", runner.MaxResponseBytes+1)), nil
	})}
	if _, err := c.Do(form(t, url.Values{"a": {"b"}})); !errors.Is(err, runner.ErrResponseTooLarge) {
		t.Errorf("oversized answer: %v, want ErrResponseTooLarge", err)
	}
	if calls.Load() != 1 {
		t.Errorf("oversized answer: %d attempts, want 1", calls.Load())
	}
	c = &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		return response(200, strings.Repeat("x", runner.MaxResponseBytes)), nil
	})}
	if res, err := c.Do(form(t, url.Values{"a": {"b"}})); err != nil || len(res.Body) != runner.MaxResponseBytes {
		t.Errorf("an answer of exactly the cap: %v", err)
	}
}

func TestClientTimesOutASlowTarget(t *testing.T) {
	var calls atomic.Int32
	c := &runner.Client{
		Timeout: 20 * time.Millisecond,
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			<-r.Context().Done()
			return nil, r.Context().Err()
		}),
	}
	start := time.Now()
	_, err := c.Do(form(t, url.Values{"a": {"b"}}))
	if !errors.Is(err, runner.ErrNetwork) {
		t.Fatalf("slow target: %v, want ErrNetwork", err)
	}
	if calls.Load() != 2 {
		t.Errorf("%d attempts, want 2", calls.Load())
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("gave up after %v, want about two timeouts", d)
	}
}

func TestClientStopsWhenTheCallerCancels(t *testing.T) {
	ok := &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) { return response(200, "{}"), nil })}
	if _, err := ok.Do(form(t, url.Values{"a": {"b"}})); err != nil {
		t.Fatalf("Do: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	c := &runner.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		cancel()
		return nil, r.Context().Err()
	})}
	req := form(t, url.Values{"a": {"b"}}).WithContext(ctx)
	if _, err := c.Do(req); !errors.Is(err, context.Canceled) || errors.Is(err, runner.ErrNetwork) {
		t.Errorf("Do = %v, want context.Canceled and no retry", err)
	}
	if calls.Load() != 1 {
		t.Errorf("%d attempts after cancellation, want 1", calls.Load())
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var calls atomic.Int32
	c := &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return response(302, "", "Location", "http://203.0.113.9/elsewhere"), nil
	})}
	res, err := c.Do(form(t, url.Values{"a": {"b"}}))
	if err != nil || res == nil || res.Status != 302 || calls.Load() != 1 {
		t.Errorf("Do = %+v, %v after %d attempts; want the 302 itself", res, err, calls.Load())
	}
}

func TestClientRefusesABodyItCannotResend(t *testing.T) {
	ok := &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) { return response(200, "{}"), nil })}
	if _, err := ok.Do(form(t, url.Values{"a": {"b"}})); err != nil {
		t.Fatalf("Do: %v", err)
	}
	var calls atomic.Int32
	c := &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return response(200, "{}"), nil
	})}
	req, _ := http.NewRequest(http.MethodPost, tokenURL, io.NopCloser(strings.NewReader("a=b")))
	req.GetBody = nil
	if _, err := c.Do(req); err == nil {
		t.Errorf("Do accepted a body without GetBody")
	}
	if calls.Load() != 0 {
		t.Errorf("the request was sent %d times", calls.Load())
	}
}

func TestClientIsSafeForConcurrentUse(t *testing.T) {
	var calls atomic.Int32
	c := &runner.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return response(200, "{}"), nil
	})}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Do(form(t, url.Values{"a": {"b"}})); err != nil {
				t.Errorf("Do: %v", err)
			}
			_ = c.Evidence()
		}()
	}
	wg.Wait()
	if calls.Load() != 20 {
		t.Errorf("%d round trips, want 20", calls.Load())
	}
}
