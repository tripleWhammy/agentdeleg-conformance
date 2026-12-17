//go:build keycloak

// Package keycloak_test runs the whole suite against the live compose stack in this directory.
// It is opt-in: start the stack, export the variables in README.md, then
// go test -race -tags=keycloak ./deploy/...
package keycloak_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/cli"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

// ADC-AC-15: the full suite finishes in time (NFR-2) and stores an honest results.json.
func TestLiveKeycloakRun(t *testing.T) {
	const limit = 10 * time.Minute
	out := t.TempDir()
	var stdout, stderr bytes.Buffer

	start := time.Now()
	code := cli.Main([]string{
		"run",
		"--target", "../../../targets/examples/keycloak.yaml",
		"--profile", "core,delegation,adversarial,audit",
		"--out", out,
	}, &stdout, &stderr, cli.Deps{})
	took := time.Since(start)
	t.Logf("exit %d after %s\n%s%s", code, took, stdout.String(), stderr.String())

	if took > limit {
		t.Errorf("the run took %s, want at most %s", took, limit)
	}
	// A MUST failure is a finding about Keycloak, not a broken run.
	if code != runner.ExitOK && code != runner.ExitMustFail {
		t.Fatalf("exit %d, want %d or %d", code, runner.ExitOK, runner.ExitMustFail)
	}

	data, err := os.ReadFile(filepath.Join(out, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc report.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("results.json: %v", err)
	}
	if doc.Target.Kind != "authorization_server" {
		t.Errorf("target kind = %q, want authorization_server", doc.Target.Kind)
	}
	if len(doc.Results) == 0 {
		t.Errorf("results.json holds no result")
	}
	for _, r := range doc.Results {
		t.Logf("%s %s: %s", r.ID, r.Status, r.Observed)
		if r.Status == catalog.Error {
			t.Errorf("%s: error: %s", r.ID, r.Observed)
		}
	}
}
