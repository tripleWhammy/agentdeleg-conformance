package runner

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRetryAfterAcceptsOnlyShortWholeSeconds(t *testing.T) {
	cases := map[string]time.Duration{
		"1": time.Second, "5": 5 * time.Second, " 3 ": 3 * time.Second, "05": 5 * time.Second,
		"0": 0, "6": 0, "-1": 0, "1.5": 0, "": 0, "abc": 0, "99999999999999999999": 0,
		"Wed, 21 Oct 2015 07:28:00 GMT": 0,
	}
	for in, want := range cases {
		got, ok := retryAfter(in)
		if ok != (want != 0) || got != want {
			t.Errorf("retryAfter(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}
}

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNetworkErrorKeepsItsCause(t *testing.T) {
	cause := errors.New("connection refused")
	c := &Client{Transport: rt(func(*http.Request) (*http.Response, error) { return nil, cause })}
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	_, err := c.Do(req)
	if !errors.Is(err, ErrNetwork) || !errors.Is(err, cause) {
		t.Errorf("Do = %v, want ErrNetwork wrapping the cause", err)
	}
}

func TestOneRetryEvenWhenTheRetryIsUnavailable(t *testing.T) {
	calls := 0
	c := &Client{
		Sleep: func(time.Duration) { t.Error("slept after a network failure") },
		Transport: rt(func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("reset")
			}
			return &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"1"}}, Body: io.NopCloser(strings.NewReader("busy"))}, nil
		}),
	}
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	res, err := c.Do(req)
	if err != nil || res.Status != 503 || calls != 2 {
		t.Errorf("Do = %+v, %v after %d attempts; want the 503 itself after 2", res, err, calls)
	}
	if ev := c.Evidence(); ev == nil || ev.Retries != 1 || ev.ResponseStatus != 503 {
		t.Errorf("evidence = %+v", ev)
	}
}
