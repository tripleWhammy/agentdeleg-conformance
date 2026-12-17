package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

// errNoGetBody is returned, before anything is sent, for a body the client could not resend.
var errNoGetBody = errors.New("runner: request has a body but no GetBody, so it cannot be retried")

// attempt is the outcome of one round trip.
type attempt struct {
	res *Response
	err error
	// retryable is true for a failure below HTTP that may be tried once more.
	retryable bool
}

// do implements Client.Do.
func (c *Client) do(req *http.Request) (*Response, error) {
	if req == nil {
		return nil, errors.New("runner: nil request")
	}
	if hasBody(req) && req.GetBody == nil {
		return nil, errNoGetBody
	}
	evidenceRequest, err := describe(req)
	if err != nil {
		return nil, err
	}

	status := 0
	retries := 0
	defer func() { c.record(evidenceRequest, status, retries) }()

	first := c.attempt(req)
	if first.res != nil {
		status = first.res.Status
	}
	switch {
	case first.err == nil && !unavailable(first.res.Status):
		return first.res, nil
	case first.err != nil && !first.retryable:
		return nil, first.err
	case first.err == nil:
		// 429 or 503: wait for a short Retry-After, then try once more.
		if d, ok := retryAfter(first.res.Header.Get("Retry-After")); ok {
			c.sleep(d)
		}
	}

	retries = 1
	second := c.attempt(req)
	if second.res != nil {
		status = second.res.Status
	}
	switch {
	case second.err != nil && !second.retryable:
		return nil, second.err
	case second.err != nil:
		return nil, fmt.Errorf("%w: %w", ErrNetwork, second.err)
	case first.err == nil && unavailable(second.res.Status):
		return nil, fmt.Errorf("%w: status %d", ErrUnavailable, second.res.Status)
	}
	return second.res, nil
}

// attempt sends req once with its own timeout and reads the whole answer.
func (c *Client) attempt(req *http.Request) attempt {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	defer cancel()

	out := req.Clone(ctx)
	// A transport may read Body unconditionally; NoBody is the explicit "nothing to send".
	out.Body = http.NoBody
	if hasBody(req) {
		body, err := req.GetBody()
		if err != nil {
			return attempt{err: fmt.Errorf("runner: rewind request body: %w", err)}
		}
		out.Body = body
	}

	rt := c.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	hres, err := rt.RoundTrip(out)
	if err == nil && hres == nil {
		err = errors.New("runner: transport returned neither a response nor an error")
	}
	if err != nil {
		return c.failure(req, err)
	}
	defer func() { _ = hres.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(hres.Body, MaxResponseBytes+1))
	res := &Response{Status: hres.StatusCode, Header: hres.Header, Body: body}
	if err != nil {
		a := c.failure(req, fmt.Errorf("runner: read response body: %w", err))
		a.res = &Response{Status: hres.StatusCode, Header: hres.Header}
		return a
	}
	if len(body) > MaxResponseBytes {
		return attempt{
			res: &Response{Status: hres.StatusCode, Header: hres.Header},
			err: fmt.Errorf("%w (status %d)", ErrResponseTooLarge, hres.StatusCode),
		}
	}
	return attempt{res: res}
}

// failure classifies an error below HTTP: the safety caps and a finished caller context are final.
func (c *Client) failure(req *http.Request, err error) attempt {
	if errors.Is(err, safety.ErrBodyTooLarge) || errors.Is(err, safety.ErrBudgetExceeded) ||
		req.Context().Err() != nil {
		return attempt{err: err}
	}
	return attempt{err: err, retryable: true}
}

// record stores the evidence of one Do that sent something.
func (c *Client) record(request string, status, retries int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := retries
	if c.evidence != nil {
		total += c.evidence.Retries
	}
	c.evidence = &report.Evidence{Request: request, ResponseStatus: status, Retries: total}
}

// evidenceCopy implements Client.Evidence.
func (c *Client) evidenceCopy() *report.Evidence {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.evidence == nil {
		return nil
	}
	ev := *c.evidence
	return &ev
}

func (c *Client) sleep(d time.Duration) {
	if c.Sleep != nil {
		c.Sleep(d)
		return
	}
	time.Sleep(d)
}

// hasBody reports whether req carries a body.
func hasBody(req *http.Request) bool { return req.Body != nil && req.Body != http.NoBody }

// describe gives the evidence line of req: the form body as sent, otherwise "METHOD URL".
func describe(req *http.Request) (string, error) {
	media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		method := req.Method
		if method == "" {
			method = http.MethodGet
		}
		return method + " " + req.URL.String(), nil
	}
	if !hasBody(req) {
		return "", nil
	}
	body, err := req.GetBody()
	if err != nil {
		return "", fmt.Errorf("runner: read request body: %w", err)
	}
	defer func() { _ = body.Close() }()
	b, err := io.ReadAll(body)
	if err != nil {
		return "", fmt.Errorf("runner: read request body: %w", err)
	}
	return string(b), nil
}

// unavailable reports whether status asks the client to come back later.
func unavailable(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

// retryAfter accepts a whole number of seconds from 1 to MaxRetryAfter.
func retryAfter(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" || strings.Trim(v, "0123456789") != "" || len(v) > 3 {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, false
	}
	d := time.Duration(n) * time.Second
	if d < time.Second || d > MaxRetryAfter {
		return 0, false
	}
	return d, true
}
