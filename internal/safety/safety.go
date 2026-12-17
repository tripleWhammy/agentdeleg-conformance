// Package safety is the interlock and the request caps (FR-9).
package safety

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Caps on every run.
const (
	MaxActDepth           = 16          // deepest act chain the suite builds or sends
	MaxBodyBytes          = 64 * 1024   // largest request body
	MaxRequestsPerProfile = 200         // requests between two NextProfile calls
	NonLocalInterval      = time.Second // least time between two requests to a non-local target
)

// AuthorisedBy values, as recorded in results.json.
const (
	ByLoopback          = "loopback"
	ByPrivate           = "private"
	ByAuthorizedTargets = "authorized_targets"
	ByFlag              = "flag"
)

// Errors.
var (
	ErrRefused        = errors.New("safety: target is not local, private or authorised")
	ErrBodyTooLarge   = errors.New("safety: request body exceeds 64 KiB")
	ErrBudgetExceeded = errors.New("safety: more than 200 requests in one profile")
)

// Class is the kind of network an address is on.
type Class int

// Address classes, from most to least local.
const (
	Loopback Class = iota + 1
	Private
	Public
)

// Resolver is the part of *net.Resolver the interlock uses.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Decision is the interlock's answer for a run that may proceed.
type Decision struct {
	AuthorisedBy string // one of the By* constants
	Local        bool   // every address is loopback or private: no rate limit
}

// Classify returns the class of one address.
//
// An IPv4-mapped IPv6 address is judged as its IPv4 address. Only loopback (127.0.0.0/8, ::1),
// RFC 1918 and RFC 4193 addresses are local; everything else, including link-local, carrier-grade
// NAT, unspecified, multicast and the zero Addr, is Public.
func Classify(addr netip.Addr) Class {
	if !addr.IsValid() {
		return Public
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		b := addr.As4()
		switch {
		case b[0] == 127:
			return Loopback
		case b[0] == 10:
			return Private
		case b[0] == 172 && b[1]&0xf0 == 16:
			return Private
		case b[0] == 192 && b[1] == 168:
			return Private
		}
		return Public
	}
	if addr == netip.IPv6Loopback() {
		return Loopback
	}
	if b := addr.As16(); b[0]&0xfe == 0xfc {
		return Private
	}
	return Public
}

// Check decides whether a run against hosts may proceed.
//
// Its only outside call is r.LookupNetIP, once per distinct host name; IP literals are not
// resolved. It writes to stderr only when flag is what lets the run proceed.
func Check(ctx context.Context, hosts, authorized []string, flag bool, r Resolver, stderr io.Writer) (Decision, error) {
	if len(hosts) == 0 {
		return Decision{}, fmt.Errorf("%w: the target names no host", ErrRefused)
	}
	allLoopback := true
	var nonLocal []string // in host order, each once
	seen := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		if seen[host] {
			continue
		}
		seen[host] = true
		local, loopback := classifyHost(ctx, host, r)
		if !local {
			nonLocal = append(nonLocal, host)
			continue
		}
		if !loopback {
			allLoopback = false
		}
	}
	if len(nonLocal) == 0 {
		if allLoopback {
			return Decision{AuthorisedBy: ByLoopback, Local: true}, nil
		}
		return Decision{AuthorisedBy: ByPrivate, Local: true}, nil
	}

	var unlisted []string
	for _, host := range nonLocal {
		if !listed(host, authorized) {
			unlisted = append(unlisted, host)
		}
	}
	if len(unlisted) == 0 {
		return Decision{AuthorisedBy: ByAuthorizedTargets, Local: false}, nil
	}
	if flag {
		if stderr != nil {
			_, _ = fmt.Fprintf(stderr, "adc: --i-am-authorized: proceeding against hosts that are not local, private or in authorized_targets: %s\n", joinHosts(unlisted))
		}
		return Decision{AuthorisedBy: ByFlag, Local: false}, nil
	}
	return Decision{}, fmt.Errorf("%w: not local, private or in authorized_targets: %s", ErrRefused, joinHosts(unlisted))
}

// classifyHost reports whether every address of host is loopback or private (local) and whether
// every address is loopback. A failed lookup or an empty answer is not local.
func classifyHost(ctx context.Context, host string, r Resolver) (local, loopback bool) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		if r == nil {
			return false, false
		}
		got, err := r.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return false, false
		}
		addrs = got
	}
	if len(addrs) == 0 {
		return false, false
	}
	loopback = true
	for _, a := range addrs {
		switch Classify(a) {
		case Loopback:
		case Private:
			loopback = false
		default:
			return false, false
		}
	}
	return true, loopback
}

// listed reports whether authorized holds host, as a whole string without regard to case.
func listed(host string, authorized []string) bool {
	for _, a := range authorized {
		if strings.EqualFold(a, host) {
			return true
		}
	}
	return false
}

// joinHosts lists host names for one line of text; a name with a control or non-printable
// character is quoted so that it cannot break the line.
func joinHosts(hosts []string) string {
	out := make([]string, len(hosts))
	for i, h := range hosts {
		if strings.IndexFunc(h, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			h = strconv.Quote(h)
		}
		out[i] = h
	}
	return strings.Join(out, ", ")
}

// Transport enforces the request caps in front of Base.
type Transport struct {
	Base  http.RoundTripper   // nil means http.DefaultTransport
	Local bool                // false: at most one request per NonLocalInterval
	Sleep func(time.Duration) // nil means time.Sleep
	Now   func() time.Time    // nil means time.Now

	mu      sync.Mutex
	profile int
	total   int
	last    time.Time
}

// RoundTrip implements http.RoundTripper.
//
// It refuses a body over MaxBodyBytes and a request over the per-profile budget without calling
// Base, spaces requests to a non-local target NonLocalInterval apart, then hands the request to
// Base and returns what Base returns.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	req, err := capBody(req)
	if err != nil {
		return nil, err
	}

	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	var wait time.Duration
	t.mu.Lock()
	if t.profile >= MaxRequestsPerProfile {
		t.mu.Unlock()
		closeBody(req)
		return nil, ErrBudgetExceeded
	}
	first := t.total == 0
	t.profile++
	t.total++
	if !t.Local {
		// Reserve a start slot under the lock so that concurrent callers are spaced too; the
		// wait itself happens outside the lock.
		start := now()
		if !first {
			if next := t.last.Add(NonLocalInterval); start.Before(next) {
				wait = next.Sub(start)
				start = next
			}
		}
		t.last = start
	}
	t.mu.Unlock()

	if wait > 0 {
		if t.Sleep != nil {
			t.Sleep(wait)
		} else {
			time.Sleep(wait)
		}
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

// capBody enforces MaxBodyBytes. A body whose length is not known (a negative ContentLength, or a
// zero ContentLength with a body, which net/http also treats as unknown) is read, keeping at most
// MaxBodyBytes+1 bytes, and replaced on a shallow copy of req so that the caller's request is
// not modified. On an error the body is closed.
func capBody(req *http.Request) (*http.Request, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return req, nil
	}
	if req.ContentLength > MaxBodyBytes {
		closeBody(req)
		return nil, fmt.Errorf("%w: %d bytes", ErrBodyTooLarge, req.ContentLength)
	}
	if req.ContentLength > 0 {
		return req, nil
	}
	buf, err := io.ReadAll(io.LimitReader(req.Body, MaxBodyBytes+1))
	closeBody(req)
	if err != nil {
		return nil, fmt.Errorf("safety: reading the request body: %w", err)
	}
	if len(buf) > MaxBodyBytes {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrBodyTooLarge, MaxBodyBytes)
	}
	out := new(http.Request)
	*out = *req
	out.ContentLength = int64(len(buf))
	if len(buf) == 0 {
		out.Body = http.NoBody
		out.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
		return out, nil
	}
	out.Body = io.NopCloser(bytes.NewReader(buf))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buf)), nil }
	return out, nil
}

func closeBody(req *http.Request) {
	if req != nil && req.Body != nil {
		_ = req.Body.Close()
	}
}

// NextProfile starts a new per-profile request budget.
func (t *Transport) NextProfile() {
	t.mu.Lock()
	t.profile = 0
	t.mu.Unlock()
}

// Total returns how many requests reached Base.
func (t *Transport) Total() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.total
}
