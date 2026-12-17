package safety

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"sort"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu     sync.Mutex
	n      int
	starts []time.Time
	now    func() time.Time
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	if r.now != nil {
		r.starts = append(r.starts, r.now())
	}
	return &http.Response{StatusCode: 204, Body: http.NoBody, Request: req}, nil
}

// A zero ContentLength with a body is an unknown length (as in net/http), so the cap still holds.
func TestZeroContentLengthBodyIsMeasured(t *testing.T) {
	rec := &recorder{}
	tr := &Transport{Base: rec, Local: true}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/", io.NopCloser(bytes.NewReader(make([]byte, MaxBodyBytes+1))))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 0
	if _, err := tr.RoundTrip(req); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("got %v, want ErrBodyTooLarge", err)
	}
	if rec.n != 0 || tr.Total() != 0 {
		t.Fatalf("Base saw %d, Total %d, want 0 and 0", rec.n, tr.Total())
	}
}

// A measured body is replaced on a copy: the caller's request keeps its ContentLength.
func TestMeasuredBodyDoesNotModifyRequest(t *testing.T) {
	tr := &Transport{Base: &recorder{}, Local: true}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/", io.NopCloser(bytes.NewReader([]byte("a=b"))))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if req.ContentLength != -1 {
		t.Fatalf("ContentLength of the caller's request changed to %d", req.ContentLength)
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func TestConcurrentNonLocalCallersAreSpaced(t *testing.T) {
	c := &fakeClock{t: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	var mu sync.Mutex
	var waits []time.Duration
	tr := &Transport{Base: &recorder{}, Sleep: func(d time.Duration) {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
	}, Now: c.now}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
			if _, err := tr.RoundTrip(req); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	// With the clock standing still, the nine callers after the first wait 1 s, 2 s, ... 9 s.
	sort.Slice(waits, func(i, j int) bool { return waits[i] < waits[j] })
	if len(waits) != 9 {
		t.Fatalf("waits = %v, want 9", waits)
	}
	for i, d := range waits {
		if want := time.Duration(i+1) * NonLocalInterval; d != want {
			t.Fatalf("waits = %v, want 1s to 9s", waits)
		}
	}
}
