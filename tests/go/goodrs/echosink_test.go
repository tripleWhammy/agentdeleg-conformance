package goodrs_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/echosink"
)

func sinkCall(s *echosink.Server, method, path, body string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestEchoSinkRecords(t *testing.T) {
	s := echosink.New()
	if n := len(s.Records()); n != 0 {
		t.Fatalf("a new sink has %d records", n)
	}
	calls := []struct{ method, path string }{
		{http.MethodGet, "/echo"}, {http.MethodPost, "/a/b"}, {http.MethodDelete, "/"}, {http.MethodPut, "/echo"},
	}
	for i, c := range calls {
		rec := sinkCall(s, c.method, c.path+"?q=1", "body", map[string]string{"Authorization": fmt.Sprintf("Bearer token-%d", i), "X-Test": "yes"})
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Fatalf("%s %s: status %d body %q, want 200 {\"ok\":true}", c.method, c.path, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
	}
	recs := s.Records()
	if len(recs) != len(calls) {
		t.Fatalf("%d records, want %d", len(recs), len(calls))
	}
	for i, c := range calls {
		if recs[i].Method != c.method || recs[i].Path != c.path {
			t.Errorf("record %d = %s %s, want %s %s (oldest first, path without the query)", i, recs[i].Method, recs[i].Path, c.method, c.path)
		}
		if got := recs[i].Header.Get("Authorization"); got != fmt.Sprintf("Bearer token-%d", i) {
			t.Errorf("record %d Authorization = %q", i, got)
		}
		if recs[i].Header.Get("X-Test") != "yes" {
			t.Errorf("record %d lost the X-Test header", i)
		}
	}

	// Records returns a copy: a caller's changes do not reach the sink.
	recs[0].Header.Set("Authorization", "changed")
	recs[0].Path = "/changed"
	recs = append(recs[:1], recs[2:]...)
	again := s.Records()
	if len(again) != len(calls) || again[0].Path != "/echo" || again[0].Header.Get("Authorization") != "Bearer token-0" {
		t.Errorf("a caller's change to Records() shows in the sink: %d records, first %s %q",
			len(again), again[0].Path, again[0].Header.Get("Authorization"))
	}
	_ = recs
}

func TestEchoSinkBounds(t *testing.T) {
	s := echosink.New()
	// An oversized body is neither kept nor a reason to fail.
	if rec := sinkCall(s, http.MethodPost, "/big", strings.Repeat("x", 1<<20), nil); rec.Code != http.StatusOK {
		t.Fatalf("1 MiB body: status %d, want 200", rec.Code)
	}
	for i := 0; i < echosink.MaxRecords+4; i++ {
		if rec := sinkCall(s, http.MethodGet, fmt.Sprintf("/n/%d", i), "", nil); rec.Code != http.StatusOK {
			t.Fatalf("request %d: status %d", i, rec.Code)
		}
	}
	recs := s.Records()
	if len(recs) != echosink.MaxRecords {
		t.Fatalf("%d records, want the newest %d", len(recs), echosink.MaxRecords)
	}
	if first, last := recs[0].Path, recs[len(recs)-1].Path; first != "/n/4" || last != fmt.Sprintf("/n/%d", echosink.MaxRecords+3) {
		t.Errorf("kept %s .. %s, want /n/4 .. /n/%d (the oldest are dropped first)", first, last, echosink.MaxRecords+3)
	}
}

func TestEchoSinkConcurrent(t *testing.T) {
	s := echosink.New()
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	const n = 32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := http.Post(srv.URL+fmt.Sprintf("/c/%d", i), "text/plain", strings.NewReader("x"))
			if err != nil {
				t.Errorf("request %d: %v", i, err)
				return
			}
			res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Errorf("request %d: status %d", i, res.StatusCode)
			}
			_ = s.Records()
		}(i)
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, r := range s.Records() {
		seen[r.Path] = true
	}
	if len(seen) != n {
		t.Errorf("%d distinct paths recorded, want %d", len(seen), n)
	}
}
