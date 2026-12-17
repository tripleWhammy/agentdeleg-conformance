// Package echosink is the downstream sink fixture: it records what it is sent (FR-7).
package echosink

import (
	"io"
	"net/http"
	"sync"
)

// MaxRecords is how many requests the sink keeps; older ones are dropped first.
const MaxRecords = 1000

// maxBodyRead is how much of a request body the sink reads (and discards).
const maxBodyRead = 64 << 10

// Record is one request the sink received.
type Record struct {
	Method string
	Path   string
	Header http.Header
}

// Server is the fixture.
type Server struct {
	mu      sync.Mutex
	records []Record
}

// New builds an empty sink.
func New() *Server { return &Server{} }

// Handler records every request and answers 200.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxBodyRead))
		}
		s.add(Record{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone()})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
}

// add keeps rec, dropping the oldest record once MaxRecords are kept.
func (s *Server) add(rec Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.records) >= MaxRecords {
		n := copy(s.records, s.records[len(s.records)-MaxRecords+1:])
		s.records = s.records[:n]
	}
	s.records = append(s.records, rec)
}

// Records returns a copy of what was received, oldest first.
func (s *Server) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, len(s.records))
	for i, r := range s.records {
		out[i] = Record{Method: r.Method, Path: r.Path, Header: r.Header.Clone()}
	}
	return out
}
