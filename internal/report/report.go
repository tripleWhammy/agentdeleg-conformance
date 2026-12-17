package report

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
)

// MaxFileBytes is the largest results.json Parse accepts.
const MaxFileBytes = 16 << 20

// ErrUnredacted is wrapped by the error Check returns.
var ErrUnredacted = errors.New("report: unredacted secret")

// ErrInvalid is wrapped by the error Parse and Marshal return for a document that breaks the schema.
var ErrInvalid = errors.New("report: invalid results document")

// Summarize counts results.
func Summarize(results []Result) Summary {
	var s Summary
	for _, r := range results {
		switch r.Status {
		case catalog.Fail:
			switch r.Level {
			case catalog.Must:
				s.MustFail++
			case catalog.Should:
				s.ShouldFail++
			}
		case catalog.Pass:
			s.Pass++
		case catalog.Report:
			s.Report++
		case catalog.Skipped:
			s.Skipped++
		case catalog.Error:
			s.Error++
		}
	}
	return s
}

// Redact removes secrets from s (FR-10).
func Redact(s string, secrets []string) string { return redact(s, secrets) }

// Sanitize returns a deep copy of doc with every observed and evidence.request redacted.
func Sanitize(doc *Document, secrets []string) *Document {
	if doc == nil {
		return nil
	}
	out := *doc
	out.Capabilities = copyMap(doc.Capabilities)
	out.Profiles = copyStrings(doc.Profiles)
	if doc.Results != nil {
		out.Results = make([]Result, len(doc.Results))
		for i, r := range doc.Results {
			r.Refs = copyStrings(r.Refs)
			r.Observed = Redact(r.Observed, secrets)
			if r.Evidence != nil {
				ev := *r.Evidence
				ev.Request = Redact(ev.Request, secrets)
				r.Evidence = &ev
			}
			out.Results[i] = r
		}
	}
	return &out
}

func copyStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append(make([]string, 0, len(s)), s...)
}

func copyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = copyValue(v)
	}
	return out
}

// copyValue deep-copies the JSON-shaped values a capabilities map holds.
func copyValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return copyMap(t)
	case []any:
		if t == nil {
			return t
		}
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = copyValue(e)
		}
		return out
	case []string:
		return copyStrings(t)
	default:
		return v
	}
}

// Check is the redaction check that runs on every write.
func Check(data []byte, secrets []string) error { return check(data, secrets) }

// Marshal validates doc and encodes it as results.json.
func Marshal(doc *Document) ([]byte, error) { return marshal(doc) }

// Parse decodes and validates a results.json.
func Parse(data []byte) (*Document, error) { return parse(data) }

// WriteFile runs Check and then replaces path atomically.
func WriteFile(path string, data []byte, secrets []string) error {
	if err := Check(data, secrets); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("report: create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("report: write %s: %w", path, err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("report: write %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("report: write %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("report: write %s: %w", path, err)
	}
	return nil
}
