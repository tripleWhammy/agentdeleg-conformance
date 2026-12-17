package delegation_test

import (
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
	"github.com/tripleWhammy/agentdeleg-conformance/profiles/delegation"
	"github.com/tripleWhammy/agentdeleg-conformance/tests/go/selftest"
)

// ADC-AC-08: with actor_token false, the tests that need an actor token are skipped, never failed.
func TestO8AC08_WithoutActorTokenTheProfileSkipsAndStillClassifies(t *testing.T) {
	results := selftest.Run(t, profile, delegation.Tests(), selftest.Options{
		Target: func(tg *config.Target) { tg.Capabilities.ActorToken = false },
	})
	if len(results) != 8 {
		t.Fatalf("%d results, want 8", len(results))
	}
	for _, r := range results {
		if r.ID == "DEL-02" {
			if r.Status != catalog.Pass {
				t.Errorf("DEL-02: %q (observed %q), want pass: it needs no actor token", r.Status, r.Observed)
			}
			continue
		}
		if r.Status != catalog.Skipped || r.Observed != "capability actor_token=false" {
			t.Errorf("%s: %q %q, want skipped with the capability named", r.ID, r.Status, r.Observed)
		}
		if r.Evidence != nil {
			t.Errorf("%s: a skipped test sent a request: %+v", r.ID, r.Evidence)
		}
	}
	if code := runner.ExitCode(results); code != runner.ExitOK {
		t.Errorf("exit code %d, want %d", code, runner.ExitOK)
	}
}

// DEL-02 says which of the two it saw.
func TestDEL02SaysImpersonationOnTheGoodFixture(t *testing.T) {
	for _, r := range selftest.Run(t, profile, delegation.Tests(), selftest.Options{}) {
		if r.ID == "DEL-02" && r.Observed != "200 impersonation" {
			t.Errorf("DEL-02 observed %q, want %q", r.Observed, "200 impersonation")
		}
	}
}
