// Black-box tests of internal/safety (bead B03).
package safety_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

// fakeResolver answers from a table and never touches the network.
type fakeResolver struct {
	mu    sync.Mutex
	addrs map[string][]string
	fail  map[string]bool
	calls []string // "network host"
}

func (f *fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, network+" "+host)
	if f.fail[host] {
		return nil, errors.New("lookup " + host + ": no such host")
	}
	var out []netip.Addr
	for _, a := range f.addrs[host] {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

func resolver() *fakeResolver {
	return &fakeResolver{
		addrs: map[string][]string{
			"localhost":     {"127.0.0.1", "::1"},
			"as.internal":   {"192.168.1.5"},
			"alpha.example": {"203.0.113.10"},
			"beta.example":  {"198.51.100.7"},
			"mixed.example": {"127.0.0.1", "198.51.100.8"},
			"empty.example": {},
		},
		fail: map[string]bool{"gone.example": true},
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]safety.Class{
		"127.0.0.1": safety.Loopback, "127.255.255.254": safety.Loopback, "::1": safety.Loopback,
		"::ffff:127.0.0.1": safety.Loopback,
		"10.0.0.1":         safety.Private, "10.255.255.255": safety.Private,
		"172.16.0.1": safety.Private, "172.31.255.255": safety.Private,
		"192.168.0.1": safety.Private, "::ffff:192.168.1.1": safety.Private, "::ffff:10.1.2.3": safety.Private,
		"fc00::1": safety.Private, "fd12:3456:789a::1": safety.Private,
		"172.15.255.255": safety.Public, "172.32.0.1": safety.Public, "192.169.0.1": safety.Public,
		"11.0.0.1": safety.Public, "126.255.255.255": safety.Public, "128.0.0.1": safety.Public,
		"8.8.8.8": safety.Public, "203.0.113.10": safety.Public, "198.51.100.7": safety.Public,
		"169.254.169.254": safety.Public, "100.64.0.1": safety.Public, "0.0.0.0": safety.Public,
		"224.0.0.1": safety.Public, "255.255.255.255": safety.Public,
		"::": safety.Public, "fe80::1": safety.Public, "2001:db8::1": safety.Public,
		"2606:4700:4700::1111": safety.Public, "fe00::1": safety.Public, "::ffff:8.8.8.8": safety.Public,
	}
	for in, want := range cases {
		if got := safety.Classify(netip.MustParseAddr(in)); got != want {
			t.Errorf("Classify(%s) = %d, want %d", in, got, want)
		}
	}
	if got := safety.Classify(netip.Addr{}); got != safety.Public {
		t.Errorf("Classify(zero Addr) = %d, want Public", got)
	}
}

func check(t *testing.T, r *fakeResolver, hosts, authorized []string, flag bool) (safety.Decision, error, string) {
	t.Helper()
	var stderr bytes.Buffer
	d, err := safety.Check(context.Background(), hosts, authorized, flag, r, &stderr)
	return d, err, stderr.String()
}

func TestCheckLocalTargets(t *testing.T) {
	cases := []struct {
		name  string
		hosts []string
		flag  bool
		auth  []string
		want  safety.Decision
	}{
		{"loopback name", []string{"localhost"}, false, nil, safety.Decision{AuthorisedBy: safety.ByLoopback, Local: true}},
		{"loopback literals", []string{"127.0.0.1", "::1", "127.8.9.10"}, false, nil, safety.Decision{AuthorisedBy: safety.ByLoopback, Local: true}},
		{"flag not needed", []string{"localhost", "127.0.0.1"}, true, []string{"localhost"}, safety.Decision{AuthorisedBy: safety.ByLoopback, Local: true}},
		{"private name", []string{"as.internal"}, false, nil, safety.Decision{AuthorisedBy: safety.ByPrivate, Local: true}},
		{"loopback and private", []string{"localhost", "10.1.2.3", "as.internal", "fd00::7"}, false, nil, safety.Decision{AuthorisedBy: safety.ByPrivate, Local: true}},
		{"private with flag", []string{"192.168.7.7"}, true, nil, safety.Decision{AuthorisedBy: safety.ByPrivate, Local: true}},
	}
	for _, c := range cases {
		d, err, stderr := check(t, resolver(), c.hosts, c.auth, c.flag)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if d != c.want {
			t.Errorf("%s: decision = %+v, want %+v", c.name, d, c.want)
		}
		if stderr != "" {
			t.Errorf("%s: stderr must stay empty, got %q", c.name, stderr)
		}
	}
}

func TestCheckResolvesNamesNotLiterals(t *testing.T) {
	r := resolver()
	if _, err, _ := check(t, r, []string{"127.0.0.1", "localhost", "::1", "10.0.0.9", "as.internal"}, nil, false); err != nil {
		t.Fatalf("Check: %v", err)
	}
	want := map[string]bool{"ip localhost": true, "ip as.internal": true}
	if len(r.calls) != 2 || !want[r.calls[0]] || !want[r.calls[1]] || r.calls[0] == r.calls[1] {
		t.Errorf("resolver calls = %q, want one \"ip\" lookup per host name and none for IP literals", r.calls)
	}
}

func TestCheckRefusesNonLocalTargets(t *testing.T) {
	cases := []struct {
		name  string
		hosts []string
		auth  []string
		named []string // must be in the message
		quiet []string // must not be in the message
	}{
		{"public name", []string{"alpha.example"}, nil, []string{"alpha.example"}, nil},
		{"public literal", []string{"203.0.113.10"}, nil, []string{"203.0.113.10"}, nil},
		{"public ipv6 literal", []string{"2001:db8::1"}, nil, []string{"2001:db8::1"}, nil},
		{"link-local literal", []string{"169.254.169.254"}, nil, []string{"169.254.169.254"}, nil},
		{"local plus public", []string{"localhost", "as.internal", "beta.example"}, nil, []string{"beta.example"}, []string{"localhost", "as.internal"}},
		{"one address public", []string{"mixed.example"}, nil, []string{"mixed.example"}, nil},
		{"lookup fails", []string{"gone.example"}, nil, []string{"gone.example"}, nil},
		{"no address", []string{"empty.example"}, nil, []string{"empty.example"}, nil},
		{"unknown name", []string{"unlisted.example"}, nil, []string{"unlisted.example"}, nil},
		{"partly authorised", []string{"alpha.example", "beta.example"}, []string{"alpha.example"}, []string{"beta.example"}, []string{"alpha.example"}},
		{"authorised list names another host", []string{"alpha.example"}, []string{"alpha.example.org", "example"}, []string{"alpha.example"}, nil},
		{"no hosts at all", nil, nil, nil, nil},
	}
	for _, c := range cases {
		d, err, stderr := check(t, resolver(), c.hosts, c.auth, false)
		if !errors.Is(err, safety.ErrRefused) {
			t.Errorf("%s: error does not wrap ErrRefused: %v (decision %+v)", c.name, err, d)
			continue
		}
		if d != (safety.Decision{}) {
			t.Errorf("%s: a refusal must return the zero Decision, got %+v", c.name, d)
		}
		for _, h := range c.named {
			if !strings.Contains(err.Error(), h) {
				t.Errorf("%s: message does not name %s: %q", c.name, h, err.Error())
			}
		}
		for _, h := range c.quiet {
			if strings.Contains(err.Error(), h) {
				t.Errorf("%s: message names %s, which is not the problem: %q", c.name, h, err.Error())
			}
		}
		if stderr != "" {
			t.Errorf("%s: stderr must stay empty on a refusal, got %q", c.name, stderr)
		}
	}
}

func TestCheckAuthorizedTargets(t *testing.T) {
	want := safety.Decision{AuthorisedBy: safety.ByAuthorizedTargets, Local: false}
	cases := []struct {
		name        string
		hosts, auth []string
		flag        bool
	}{
		{"exact", []string{"alpha.example"}, []string{"alpha.example"}, false},
		{"case-insensitive", []string{"alpha.example"}, []string{"Alpha.EXAMPLE"}, false},
		{"with local hosts", []string{"localhost", "alpha.example", "10.0.0.1", "beta.example"}, []string{"beta.example", "other.example", "alpha.example"}, false},
		{"literal", []string{"203.0.113.10"}, []string{"203.0.113.10"}, false},
		{"unresolvable but listed", []string{"gone.example"}, []string{"gone.example"}, false},
		{"list wins over the flag", []string{"alpha.example"}, []string{"alpha.example"}, true},
	}
	for _, c := range cases {
		d, err, stderr := check(t, resolver(), c.hosts, c.auth, c.flag)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if d != want {
			t.Errorf("%s: decision = %+v, want %+v", c.name, d, want)
		}
		if stderr != "" {
			t.Errorf("%s: stderr must stay empty, got %q", c.name, stderr)
		}
	}
}

func TestCheckFlag(t *testing.T) {
	want := safety.Decision{AuthorisedBy: safety.ByFlag, Local: false}
	cases := []struct {
		name        string
		hosts, auth []string
		logged      []string
	}{
		{"public name", []string{"alpha.example"}, nil, []string{"alpha.example"}},
		{"two public hosts", []string{"localhost", "alpha.example", "198.51.100.99"}, nil, []string{"alpha.example", "198.51.100.99"}},
		{"unresolvable", []string{"gone.example"}, nil, []string{"gone.example"}},
		{"partly authorised", []string{"alpha.example", "beta.example"}, []string{"alpha.example"}, []string{"beta.example"}},
	}
	for _, c := range cases {
		d, err, stderr := check(t, resolver(), c.hosts, c.auth, true)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if d != want {
			t.Errorf("%s: decision = %+v, want %+v", c.name, d, want)
		}
		if strings.Count(stderr, "\n") != 1 || !strings.HasSuffix(stderr, "\n") {
			t.Errorf("%s: stderr must be exactly one line, got %q", c.name, stderr)
		}
		if !strings.Contains(stderr, "--i-am-authorized") {
			t.Errorf("%s: stderr does not mention --i-am-authorized: %q", c.name, stderr)
		}
		for _, h := range c.logged {
			if !strings.Contains(stderr, h) {
				t.Errorf("%s: stderr does not name %s: %q", c.name, h, stderr)
			}
		}
		if strings.Contains(stderr, "localhost") {
			t.Errorf("%s: stderr names a local host: %q", c.name, stderr)
		}
	}
}

// base is a RoundTripper that records what reaches it.
type base struct {
	mu     sync.Mutex
	bodies [][]byte
	starts []time.Time
	now    func() time.Time
	err    error
	resp   *http.Response
}

func (b *base) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.bodies = append(b.bodies, body)
	if b.now != nil {
		b.starts = append(b.starts, b.now())
	}
	if b.err != nil {
		return nil, b.err
	}
	if b.resp != nil {
		return b.resp, nil
	}
	return &http.Response{StatusCode: 204, Body: http.NoBody, Header: http.Header{}, Request: req}, nil
}

func (b *base) calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.bodies)
}

func post(t *testing.T, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/token", body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func get(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/jwks", nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestTransportPassesThrough(t *testing.T) {
	want := &http.Response{StatusCode: 418, Body: http.NoBody, Header: http.Header{"X-Seen": {"yes"}}}
	b := &base{resp: want}
	tr := &safety.Transport{Base: b, Local: true}
	got, err := tr.RoundTrip(post(t, strings.NewReader("grant_type=x&scope=read")))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got != want {
		t.Errorf("the response of Base must be returned unchanged")
	}
	if b.calls() != 1 || string(b.bodies[0]) != "grant_type=x&scope=read" {
		t.Errorf("Base saw %q", b.bodies)
	}
	if _, err := tr.RoundTrip(get(t)); err != nil {
		t.Errorf("a request without a body: %v", err)
	}
	if tr.Total() != 2 {
		t.Errorf("Total = %d, want 2", tr.Total())
	}

	boom := errors.New("connection reset")
	fb := &base{err: boom}
	ft := &safety.Transport{Base: fb, Local: true}
	if _, err := ft.RoundTrip(get(t)); !errors.Is(err, boom) {
		t.Errorf("an error of Base must be returned unchanged, got %v", err)
	}
	if ft.Total() != 1 {
		t.Errorf("a request Base failed still counts: Total = %d, want 1", ft.Total())
	}
}

func TestTransportDefaultBase(t *testing.T) {
	var seen int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen++
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	tr := &safety.Transport{Local: true} // Base, Sleep and Now are nil
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Post(srv.URL, "application/x-www-form-urlencoded", strings.NewReader("a=b"))
	if err != nil {
		t.Fatalf("Post through a zero Transport: %v", err)
	}
	defer resp.Body.Close()
	echoed, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(echoed) != "a=b" || seen != 1 || tr.Total() != 1 {
		t.Errorf("status %d, body %q, server saw %d, Total %d", resp.StatusCode, echoed, seen, tr.Total())
	}
}

func TestTransportBodyCap(t *testing.T) {
	exact := bytes.Repeat([]byte("a"), safety.MaxBodyBytes)
	over := bytes.Repeat([]byte("b"), safety.MaxBodyBytes+1)
	unknown := func(p []byte) *http.Request { // a body whose length the transport must measure by reading
		req := post(t, io.NopCloser(bytes.NewReader(p)))
		req.ContentLength = -1
		return req
	}
	b := &base{}
	tr := &safety.Transport{Base: b, Local: true}

	for name, req := range map[string]*http.Request{"known length": post(t, bytes.NewReader(exact)), "unknown length": unknown(exact)} {
		before := b.calls()
		if _, err := tr.RoundTrip(req); err != nil {
			t.Fatalf("%s: a body of exactly MaxBodyBytes was refused: %v", name, err)
		}
		if b.calls() != before+1 || !bytes.Equal(b.bodies[before], exact) {
			t.Fatalf("%s: Base must receive the whole body (%d calls, %d bytes)", name, b.calls()-before, len(b.bodies[len(b.bodies)-1]))
		}
	}
	for name, req := range map[string]*http.Request{"known length": post(t, bytes.NewReader(over)), "unknown length": unknown(over)} {
		resp, err := tr.RoundTrip(req)
		if !errors.Is(err, safety.ErrBodyTooLarge) {
			t.Errorf("%s: error does not wrap ErrBodyTooLarge: %v", name, err)
		}
		if resp != nil {
			t.Errorf("%s: a response came back with the error", name)
		}
	}
	if b.calls() != 2 || tr.Total() != 2 {
		t.Errorf("an oversized request must not reach Base or be counted: Base saw %d, Total %d, want 2 and 2", b.calls(), tr.Total())
	}
	// Refused requests do not use up the budget: 198 more still pass, the next one does not.
	for i := 0; i < safety.MaxRequestsPerProfile-2; i++ {
		if _, err := tr.RoundTrip(get(t)); err != nil {
			t.Fatalf("request %d after two oversized ones: %v", i+3, err)
		}
	}
	if _, err := tr.RoundTrip(get(t)); !errors.Is(err, safety.ErrBudgetExceeded) {
		t.Errorf("request 201: error does not wrap ErrBudgetExceeded: %v", err)
	}
}

func TestTransportBudgetPerProfile(t *testing.T) {
	b := &base{err: errors.New("refused")} // failures count too
	tr := &safety.Transport{Base: b, Local: true}
	for i := 1; i <= safety.MaxRequestsPerProfile; i++ {
		if _, err := tr.RoundTrip(get(t)); errors.Is(err, safety.ErrBudgetExceeded) || err == nil {
			t.Fatalf("request %d: got %v, want the error of Base", i, err)
		}
	}
	for i := 0; i < 3; i++ {
		resp, err := tr.RoundTrip(post(t, strings.NewReader("x=1")))
		if !errors.Is(err, safety.ErrBudgetExceeded) || resp != nil {
			t.Fatalf("request over the budget: %v, %v", resp, err)
		}
	}
	if b.calls() != safety.MaxRequestsPerProfile || tr.Total() != safety.MaxRequestsPerProfile {
		t.Fatalf("Base saw %d, Total %d, want %d for both", b.calls(), tr.Total(), safety.MaxRequestsPerProfile)
	}
	tr.NextProfile()
	b.err = nil
	if _, err := tr.RoundTrip(get(t)); err != nil {
		t.Fatalf("first request of the next profile: %v", err)
	}
	if tr.Total() != safety.MaxRequestsPerProfile+1 {
		t.Errorf("NextProfile must not reset Total: %d", tr.Total())
	}
	tr.NextProfile()
	tr.NextProfile()
	for i := 1; i <= safety.MaxRequestsPerProfile; i++ {
		if _, err := tr.RoundTrip(get(t)); err != nil {
			t.Fatalf("request %d of a fresh profile: %v", i, err)
		}
	}
	if _, err := tr.RoundTrip(get(t)); !errors.Is(err, safety.ErrBudgetExceeded) {
		t.Errorf("request 201 of a fresh profile: %v", err)
	}
}

// clock is a fake time source; sleeping moves it forward.
type clock struct {
	mu    sync.Mutex
	t     time.Time
	slept []time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) sleep(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.slept = append(c.slept, d)
	if d > 0 {
		c.t = c.t.Add(d)
	}
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *clock) total() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	var sum time.Duration
	for _, d := range c.slept {
		if d > 0 {
			sum += d
		}
	}
	return sum
}

func TestTransportRateLimitsNonLocalTargets(t *testing.T) {
	c := &clock{t: time.Date(2027, 5, 10, 10, 0, 0, 0, time.UTC)}
	b := &base{now: c.now}
	tr := &safety.Transport{Base: b, Local: false, Sleep: c.sleep, Now: c.now}
	send := func() {
		t.Helper()
		if _, err := tr.RoundTrip(get(t)); err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
	}
	send()
	if c.total() != 0 {
		t.Fatalf("the first request must not wait, slept %v", c.total())
	}
	send() // straight after the first
	if c.total() != safety.NonLocalInterval {
		t.Fatalf("a request straight after another must wait %v, slept %v", safety.NonLocalInterval, c.total())
	}
	c.advance(400 * time.Millisecond)
	send()
	if want := safety.NonLocalInterval + 600*time.Millisecond; c.total() != want {
		t.Fatalf("400 ms after the last request the wait is 600 ms: slept %v in all, want %v", c.total(), want)
	}
	c.advance(safety.NonLocalInterval)
	send()
	c.advance(5 * time.Second)
	send()
	if want := safety.NonLocalInterval + 600*time.Millisecond; c.total() != want {
		t.Fatalf("a request a full interval or more after the last must not wait: slept %v in all, want %v", c.total(), want)
	}
	if len(b.starts) != 5 {
		t.Fatalf("Base saw %d requests, want 5", len(b.starts))
	}
	for i := 1; i < len(b.starts); i++ {
		if gap := b.starts[i].Sub(b.starts[i-1]); gap < safety.NonLocalInterval {
			t.Errorf("requests %d and %d reached Base %v apart", i, i+1, gap)
		}
	}
}

func TestTransportLocalTargetsAreNotRateLimited(t *testing.T) {
	c := &clock{t: time.Date(2027, 5, 10, 10, 0, 0, 0, time.UTC)}
	b := &base{}
	tr := &safety.Transport{Base: b, Local: true, Sleep: c.sleep, Now: c.now}
	for i := 0; i < 50; i++ {
		if _, err := tr.RoundTrip(get(t)); err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
	}
	if c.total() != 0 || b.calls() != 50 {
		t.Errorf("local target: slept %v over %d requests, want no wait and 50", c.total(), b.calls())
	}
}

func TestTransportConcurrentBudget(t *testing.T) {
	const workers = 320
	b := &base{}
	tr := &safety.Transport{Base: b, Local: true}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var passed, refused, other int
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/token", strings.NewReader("grant_type=x"))
			if err != nil {
				return
			}
			<-start
			_, err = tr.RoundTrip(req)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				passed++
			case errors.Is(err, safety.ErrBudgetExceeded):
				refused++
			default:
				other++
			}
		}()
	}
	close(start)
	wg.Wait()
	if passed != safety.MaxRequestsPerProfile || refused != workers-safety.MaxRequestsPerProfile || other != 0 {
		t.Errorf("passed %d, refused %d, other errors %d; want %d, %d, 0", passed, refused, other, safety.MaxRequestsPerProfile, workers-safety.MaxRequestsPerProfile)
	}
	if b.calls() != safety.MaxRequestsPerProfile || tr.Total() != safety.MaxRequestsPerProfile {
		t.Errorf("Base saw %d, Total %d, want %d for both", b.calls(), tr.Total(), safety.MaxRequestsPerProfile)
	}
}
