// Package selftest runs a profile against the reference fixtures: the suite proves itself on the
// known-good world and on each known-bad variant before it judges anyone else (spec 05 section 10).
// It is test support written by the spec step; no bead changes it.
package selftest

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/bad"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

// Options change one run.
type Options struct {
	Variant string                                         // "" means the good fixture
	Target  func(*config.Target)                           // edits the fixture's target before the run
	Wrap    func(base http.RoundTripper) http.RoundTripper // goes under the safety caps; nil means none
}

// Run starts the fixtures, runs one profile through the real caps and returns the results.
func Run(t *testing.T, profile string, tests []runner.Test, o Options) []report.Result {
	t.Helper()
	fx, err := bad.Start(o.Variant)
	if err != nil {
		t.Fatalf("start fixture %q: %v", o.Variant, err)
	}
	t.Cleanup(fx.Close)
	if fx.Target == nil {
		t.Fatalf("fixture %q has no target", o.Variant)
	}
	secrets, err := fx.Target.Secrets(func(k string) string { return fx.Env[k] })
	if err != nil {
		t.Fatalf("fixture secrets: %v", err)
	}
	target := *fx.Target
	if o.Target != nil {
		o.Target(&target)
	}
	var base http.RoundTripper = http.DefaultTransport
	if o.Wrap != nil {
		base = o.Wrap(base)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := runner.Execute(ctx, runner.Options{
		Target:    &target,
		Secrets:   secrets,
		Profiles:  []string{profile},
		Tests:     tests,
		Transport: &safety.Transport{Base: base, Local: true},
	})
	if err != nil {
		t.Fatalf("run %s against %q: %v", profile, o.Variant, err)
	}
	return out.Results
}

// CheckTests checks that tests are exactly the profile's catalogue entries, in order.
func CheckTests(t *testing.T, profile string, tests func() []runner.Test) {
	t.Helper()
	entries := catalog.ByProfile(profile)
	if len(entries) == 0 {
		t.Fatalf("the catalogue has no %s entries", profile)
	}
	got := tests()
	if len(got) != len(entries) {
		t.Fatalf("%s: Tests() returns %d tests, the catalogue has %d", profile, len(got), len(entries))
	}
	for i, e := range entries {
		if got[i].ID != e.ID {
			t.Errorf("%s: test %d is %q, want %q", profile, i, got[i].ID, e.ID)
		}
		if got[i].Run == nil {
			t.Errorf("%s: %s has no Run", profile, e.ID)
		}
	}
	got[0].ID = "changed by the caller"
	if again := tests(); again[0].ID != entries[0].ID {
		t.Errorf("%s: Tests() must return a fresh slice each call", profile)
	}
}

// Want is the status map a variant must give for one profile: pass, except what the variant changes.
func Want(profile string, v bad.Variant) map[string]catalog.Status {
	m := map[string]catalog.Status{}
	for _, e := range catalog.ByProfile(profile) {
		m[e.ID] = catalog.Pass
		if s, ok := v.Expect[e.ID]; ok {
			m[e.ID] = s
		}
	}
	return m
}

// Compare checks results against a status map; every result must say what it observed and sent.
func Compare(t *testing.T, name string, results []report.Result, want map[string]catalog.Status) {
	t.Helper()
	if len(results) != len(want) {
		t.Errorf("%s: %d results, want %d", name, len(results), len(want))
	}
	for _, r := range results {
		if r.Status != want[r.ID] {
			t.Errorf("%s: %s is %q (observed %q), want %q", name, r.ID, r.Status, r.Observed, want[r.ID])
		}
		if r.Observed == "" {
			t.Errorf("%s: %s has no observed text", name, r.ID)
		}
		if r.Status != catalog.Skipped && (r.Evidence == nil || r.Evidence.Request == "") {
			t.Errorf("%s: %s has no evidence of a request", name, r.ID)
		}
	}
}

// CheckGood is ADC-AC-01 for one profile: every test passes on the good fixtures, exit code 0.
func CheckGood(t *testing.T, profile string, tests []runner.Test) {
	t.Helper()
	results := Run(t, profile, tests, Options{})
	Compare(t, "good", results, Want(profile, bad.Variant{}))
	if code := runner.ExitCode(results); code != runner.ExitOK {
		t.Errorf("good: exit code %d, want %d", code, runner.ExitOK)
	}
}

// CheckVariants is ADC-AC-02 for one profile: each known-bad variant changes exactly the ids
// mapped to it. It also holds ADC-AC-09 and ADC-AC-10: only a failing MUST gives exit code 1.
func CheckVariants(t *testing.T, profile string, tests func() []runner.Test) {
	t.Helper()
	variants := bad.Variants()
	if len(variants) != 13 {
		t.Fatalf("%d variants, want 13", len(variants))
	}
	sort.Slice(variants, func(i, j int) bool { return variants[i].Name < variants[j].Name })
	for _, v := range variants {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			results := Run(t, profile, tests(), Options{Variant: v.Name})
			expect := Want(profile, v)
			Compare(t, v.Name, results, expect)
			code := runner.ExitOK
			for _, r := range results {
				if expect[r.ID] == catalog.Fail && r.Level == catalog.Must {
					code = runner.ExitMustFail
				}
			}
			if got := runner.ExitCode(results); got != code {
				t.Errorf("%s: exit code %d, want %d", v.Name, got, code)
			}
		})
	}
}

type deadTransport struct{}

func (deadTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

// CheckUnreachable runs a profile against a target that never answers: every test is an error,
// none is a failure, and the exit code says the target was unreachable.
func CheckUnreachable(t *testing.T, profile string, tests []runner.Test) {
	t.Helper()
	results := Run(t, profile, tests, Options{
		Wrap: func(http.RoundTripper) http.RoundTripper { return deadTransport{} },
	})
	if len(results) != len(catalog.ByProfile(profile)) || len(results) == 0 {
		t.Fatalf("unreachable: %d results", len(results))
	}
	for _, r := range results {
		if r.Status != catalog.Error {
			t.Errorf("unreachable: %s is %q (observed %q), want error", r.ID, r.Status, r.Observed)
		}
		if r.Evidence == nil || r.Evidence.ResponseStatus != 0 || r.Evidence.Retries == 0 {
			t.Errorf("unreachable: %s evidence %+v, want a retried request with no answer", r.ID, r.Evidence)
		}
	}
	if code := runner.ExitCode(results); code != runner.ExitUnreachable {
		t.Errorf("unreachable: exit code %d, want %d", code, runner.ExitUnreachable)
	}
}
