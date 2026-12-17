package runner_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

var all = []string{catalog.Core, catalog.Delegation, catalog.Adversarial, catalog.Audit}

func TestExecuteRunsEverythingInCatalogueOrder(t *testing.T) {
	rec := &recorder{}
	out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, rec.run(runner.Verdict{OK: true, Observed: "ok"}))})
	var want []string
	for _, e := range catalog.All() {
		want = append(want, e.ID)
	}
	if len(want) != 30 {
		t.Fatalf("catalogue has %d entries, want 30", len(want))
	}
	if got := ids(out.Results); !reflect.DeepEqual(got, want) {
		t.Errorf("result order = %v, want %v", got, want)
	}
	if got := rec.seen(); !reflect.DeepEqual(got, want) {
		t.Errorf("run order = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(out.Profiles, all) {
		t.Errorf("Profiles = %v, want %v", out.Profiles, all)
	}
	for _, r := range out.Results {
		e, _ := catalog.Lookup(r.ID)
		if r.Title != e.Title || r.Level != e.Level || !reflect.DeepEqual(r.Refs, e.Refs) {
			t.Errorf("%s: title, level or refs differ from the catalogue: %+v", r.ID, r)
		}
		if r.Status != catalog.Pass || r.Observed != "ok" {
			t.Errorf("%s: status %q observed %q, want pass/ok", r.ID, r.Status, r.Observed)
		}
		if r.Evidence != nil {
			t.Errorf("%s: evidence %+v for a test that sent nothing, want nil", r.ID, r.Evidence)
		}
	}
}

func TestExecuteProfileSelection(t *testing.T) {
	rec := &recorder{}
	tests := testsFor(t, all, rec.run(runner.Verdict{OK: true}))
	out := execute(t, runner.Options{Target: target(nil), Tests: tests, Profiles: []string{"audit", "core", "audit"}})
	if want := []string{catalog.Core, catalog.Audit}; !reflect.DeepEqual(out.Profiles, want) {
		t.Errorf("Profiles = %v, want %v (catalogue order, no duplicates)", out.Profiles, want)
	}
	var want []string
	for _, p := range []string{catalog.Core, catalog.Audit} {
		for _, e := range catalog.ByProfile(p) {
			want = append(want, e.ID)
		}
	}
	if got := ids(out.Results); !reflect.DeepEqual(got, want) {
		t.Errorf("results = %v, want %v", got, want)
	}
	if got := rec.seen(); !reflect.DeepEqual(got, want) {
		t.Errorf("tests run = %v, want only %v", got, want)
	}
}

func TestExecuteRejectsBadPlansBeforeRunningAnything(t *testing.T) {
	ok := verdict(runner.Verdict{OK: true})
	execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, ok)}) // the good plan works

	cases := map[string]func(rec *recorder) runner.Options{
		"unknown profile": func(rec *recorder) runner.Options {
			return runner.Options{Target: target(nil), Tests: testsFor(t, all, rec.run(runner.Verdict{OK: true})), Profiles: []string{"core", "mcp-rs"}}
		},
		"no target": func(rec *recorder) runner.Options {
			return runner.Options{Tests: testsFor(t, all, rec.run(runner.Verdict{OK: true}))}
		},
		"unknown test id": func(rec *recorder) runner.Options {
			ts := testsFor(t, all, rec.run(runner.Verdict{OK: true}))
			ts = append(ts, runner.Test{ID: "CORE-99", Run: rec.run(runner.Verdict{OK: true})("CORE-99")})
			return runner.Options{Target: target(nil), Tests: ts}
		},
		"duplicate test id": func(rec *recorder) runner.Options {
			ts := testsFor(t, all, rec.run(runner.Verdict{OK: true}))
			return runner.Options{Target: target(nil), Tests: append(ts, ts[0])}
		},
		"test without Run": func(rec *recorder) runner.Options {
			ts := testsFor(t, all, rec.run(runner.Verdict{OK: true}))
			ts[3].Run = nil
			return runner.Options{Target: target(nil), Tests: ts}
		},
		"entry without a test": func(rec *recorder) runner.Options {
			ts := testsFor(t, all, rec.run(runner.Verdict{OK: true}))
			return runner.Options{Target: target(nil), Tests: ts[1:], Profiles: []string{"core"}}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{}
			out, err := runner.Execute(context.Background(), build(rec))
			if err == nil {
				t.Fatalf("Execute accepted the plan: %+v", out)
			}
			if got := rec.seen(); len(got) != 0 {
				t.Errorf("tests ran before the plan was rejected: %v", got)
			}
		})
	}

	// Tests of profiles that were not selected are not required and not run.
	rec := &recorder{}
	out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, []string{"audit"}, rec.run(runner.Verdict{OK: true})), Profiles: []string{"audit"}})
	if len(out.Results) != len(catalog.ByProfile("audit")) {
		t.Errorf("audit-only run gave %d results", len(out.Results))
	}
}

func TestVerdictMapping(t *testing.T) {
	levelOf := map[string]catalog.Level{"CORE-01": catalog.Must, "CORE-07": catalog.Should, "DEL-02": catalog.Policy, "ADV-10": catalog.Draft}
	for id, level := range levelOf {
		if e, ok := catalog.Lookup(id); !ok || e.Level != level {
			t.Fatalf("catalogue: %s is %q, want %q", id, e.Level, level)
		}
	}
	boom := errors.New("set-up: no subject token")
	cases := []struct {
		name string
		v    runner.Verdict
		want map[string]catalog.Status
		obs  string
	}{
		{"conforms", runner.Verdict{OK: true, Observed: "did it"}, map[string]catalog.Status{"CORE-01": catalog.Pass, "CORE-07": catalog.Pass, "DEL-02": catalog.Pass, "ADV-10": catalog.Pass}, "did it"},
		{"deviates", runner.Verdict{OK: false, Observed: "did not"}, map[string]catalog.Status{"CORE-01": catalog.Fail, "CORE-07": catalog.Fail, "DEL-02": catalog.Report, "ADV-10": catalog.Report}, "did not"},
		{"cannot judge", runner.Verdict{OK: true, Observed: "ignored", Err: boom}, map[string]catalog.Status{"CORE-01": catalog.Error, "CORE-07": catalog.Error, "DEL-02": catalog.Error, "ADV-10": catalog.Error}, boom.Error()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, verdict(c.v))})
			for id, want := range c.want {
				r := find(t, out.Results, id)
				if r.Status != want {
					t.Errorf("%s (%s): status %q, want %q", id, r.Level, r.Status, want)
				}
				if r.Observed != c.obs {
					t.Errorf("%s: observed %q, want %q", id, r.Observed, c.obs)
				}
			}
		})
	}
	out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, verdict(runner.Verdict{OK: true}))})
	for _, r := range out.Results {
		want := ""
		if r.Level == catalog.Draft {
			want = "actor-profile"
		}
		if r.Draft != want {
			t.Errorf("%s: draft %q, want %q (the bare name, DRAFT results only)", r.ID, r.Draft, want)
		}
	}
}

func TestPanicInATestIsAnError(t *testing.T) {
	run := func(id string) runFunc {
		return func(context.Context, *runner.Env) runner.Verdict {
			if id == "AUD-02" {
				panic("nil map")
			}
			return runner.Verdict{OK: true}
		}
	}
	out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, []string{"audit"}, run), Profiles: []string{"audit"}})
	if r := find(t, out.Results, "AUD-02"); r.Status != catalog.Error || !strings.Contains(r.Observed, "panic") {
		t.Errorf("AUD-02: status %q observed %q, want error mentioning the panic", r.Status, r.Observed)
	}
	if r := find(t, out.Results, "AUD-03"); r.Status != catalog.Pass {
		t.Errorf("AUD-03 after the panic: %q, want pass", r.Status)
	}
}

func TestCancelledContextStopsTheRun(t *testing.T) {
	execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, verdict(runner.Verdict{OK: true}))})
	ctx, cancel := context.WithCancel(context.Background())
	rec := &recorder{}
	run := func(id string) runFunc {
		inner := rec.run(runner.Verdict{OK: true})(id)
		return func(c context.Context, env *runner.Env) runner.Verdict {
			v := inner(c, env)
			if id == "CORE-02" {
				cancel()
			}
			return v
		}
	}
	out, err := runner.Execute(ctx, runner.Options{Target: target(nil), Tests: testsFor(t, all, run)})
	if !errors.Is(err, context.Canceled) || out != nil {
		t.Fatalf("Execute = %v, %v; want nil, context.Canceled", out, err)
	}
	if got := rec.seen(); !reflect.DeepEqual(got, []string{"CORE-01", "CORE-02"}) {
		t.Errorf("ran %v after cancellation, want only CORE-01 and CORE-02", got)
	}
}

type profileCounter struct {
	rtFunc
	next atomic.Int32
}

func (p *profileCounter) NextProfile() { p.next.Add(1) }

func TestEachProfileGetsAFreshBudget(t *testing.T) {
	var perProfile []int32
	pc := &profileCounter{}
	var sent atomic.Int32
	pc.rtFunc = func(*http.Request) (*http.Response, error) {
		sent.Add(1)
		return response(200, "{}"), nil
	}
	run := func(id string) runFunc {
		inner := oneGet(id)
		return func(ctx context.Context, env *runner.Env) runner.Verdict {
			perProfile = append(perProfile, pc.next.Load())
			return inner(ctx, env)
		}
	}
	out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, run), Transport: pc, Profiles: []string{"core", "audit"}})
	if got := pc.next.Load(); got != 2 {
		t.Errorf("NextProfile called %d times for two profiles, want 2", got)
	}
	nCore := len(catalog.ByProfile("core"))
	for i, n := range perProfile {
		want := int32(1)
		if i >= nCore {
			want = 2
		}
		if n != want {
			t.Errorf("test %d ran after %d NextProfile calls, want %d", i, n, want)
		}
	}
	if int(sent.Load()) != len(out.Results) {
		t.Errorf("%d requests for %d tests: the tests must use Options.Transport", sent.Load(), len(out.Results))
	}
	for _, r := range out.Results {
		if r.Evidence == nil || r.Evidence.Request != "GET "+tokenURL || r.Evidence.ResponseStatus != 200 || r.Evidence.Retries != 0 {
			t.Errorf("%s: evidence %+v, want GET %s / 200 / 0 retries", r.ID, r.Evidence, tokenURL)
		}
	}
}

func TestExitCode(t *testing.T) {
	r := func(level catalog.Level, status catalog.Status) report.Result {
		return report.Result{ID: "X", Level: level, Status: status}
	}
	cases := []struct {
		name    string
		results []report.Result
		want    int
	}{
		{"nothing ran", nil, runner.ExitOK},
		{"all pass", []report.Result{r(catalog.Must, catalog.Pass), r(catalog.Policy, catalog.Pass)}, runner.ExitOK},
		{"must fail", []report.Result{r(catalog.Must, catalog.Fail), r(catalog.Must, catalog.Pass)}, runner.ExitMustFail},
		{"should fail only", []report.Result{r(catalog.Should, catalog.Fail), r(catalog.Must, catalog.Pass)}, runner.ExitOK},
		{"policy and draft report", []report.Result{r(catalog.Policy, catalog.Report), r(catalog.Draft, catalog.Report)}, runner.ExitOK},
		{"all skipped", []report.Result{r(catalog.Must, catalog.Skipped), r(catalog.Policy, catalog.Skipped)}, runner.ExitOK},
		{"every test errored", []report.Result{r(catalog.Must, catalog.Error), r(catalog.Policy, catalog.Error)}, runner.ExitUnreachable},
		{"errors and skips only", []report.Result{r(catalog.Must, catalog.Error), r(catalog.Policy, catalog.Skipped)}, runner.ExitUnreachable},
		{"one error among passes", []report.Result{r(catalog.Must, catalog.Error), r(catalog.Policy, catalog.Pass)}, runner.ExitOK},
		{"must fail beats an error", []report.Result{r(catalog.Must, catalog.Error), r(catalog.Must, catalog.Fail)}, runner.ExitMustFail},
	}
	for _, c := range cases {
		if got := runner.ExitCode(c.results); got != c.want {
			t.Errorf("%s: ExitCode = %d, want %d", c.name, got, c.want)
		}
	}
}

// ADC-AC-06: the same target and inputs give identical id -> status maps.
func TestO8AC06_TwoRunsGiveTheSameStatuses(t *testing.T) {
	run := func(id string) runFunc {
		return func(context.Context, *runner.Env) runner.Verdict {
			switch id[len(id)-1] {
			case '1', '5':
				return runner.Verdict{OK: false, Observed: "deviates"}
			case '3':
				return runner.Verdict{Err: errors.New("set-up failed")}
			}
			return runner.Verdict{OK: true}
		}
	}
	tg := target(func(t *config.Target) { t.Capabilities.Revocation = false })
	first := execute(t, runner.Options{Target: tg, Tests: testsFor(t, all, run)})
	second := execute(t, runner.Options{Target: tg, Tests: testsFor(t, all, run), Profiles: []string{"audit", "adversarial", "delegation", "core"}})
	if !reflect.DeepEqual(statuses(first.Results), statuses(second.Results)) {
		t.Errorf("status maps differ:\n%v\n%v", statuses(first.Results), statuses(second.Results))
	}
	if !reflect.DeepEqual(ids(first.Results), ids(second.Results)) {
		t.Errorf("result order differs between the runs")
	}
	seen := map[catalog.Status]bool{}
	for _, s := range statuses(first.Results) {
		seen[s] = true
	}
	for _, s := range []catalog.Status{catalog.Pass, catalog.Fail, catalog.Report, catalog.Skipped, catalog.Error} {
		if !seen[s] {
			t.Errorf("the run has no %q result; the comparison would prove little", s)
		}
	}
}

// ADC-AC-08: with actor_token false the delegation tests that need an actor token are skipped.
func TestO8AC08_UnsupportedCapabilityIsSkippedNeverFailed(t *testing.T) {
	rec := &recorder{}
	tg := target(func(t *config.Target) { t.Capabilities.ActorToken = false })
	out := execute(t, runner.Options{Target: tg, Tests: testsFor(t, all, rec.run(runner.Verdict{OK: false, Observed: "would fail"})), Profiles: []string{"delegation"}})
	ran := map[string]bool{}
	for _, id := range rec.seen() {
		ran[id] = true
	}
	skipped := 0
	for _, r := range out.Results {
		e, _ := catalog.Lookup(r.ID)
		needs := false
		for _, q := range e.Requires {
			if q == "actor_token" {
				needs = true
			}
		}
		if !needs {
			if r.Status == catalog.Skipped || !ran[r.ID] {
				t.Errorf("%s does not need an actor token but was skipped", r.ID)
			}
			continue
		}
		skipped++
		if r.Status != catalog.Skipped {
			t.Errorf("%s: status %q, want skipped", r.ID, r.Status)
		}
		if r.Observed != "capability actor_token=false" {
			t.Errorf("%s: observed %q, want %q", r.ID, r.Observed, "capability actor_token=false")
		}
		if ran[r.ID] {
			t.Errorf("%s was run although the capability is missing", r.ID)
		}
		if r.Evidence != nil {
			t.Errorf("%s: a skipped test has evidence %+v", r.ID, r.Evidence)
		}
	}
	if skipped != 7 {
		t.Errorf("%d delegation tests skipped, want 7 (all but DEL-02)", skipped)
	}
	if r := find(t, out.Results, "DEL-02"); r.Status != catalog.Report {
		t.Errorf("DEL-02: %q, want report (it ran and deviated)", r.Status)
	}

	// The first unmet requirement, in the entry's order, is the one named.
	tg = target(func(t *config.Target) { t.Capabilities.ActorToken = false; t.Capabilities.MayAct = false })
	out = execute(t, runner.Options{Target: tg, Tests: testsFor(t, all, verdict(runner.Verdict{OK: true})), Profiles: []string{"delegation"}})
	if r := find(t, out.Results, "DEL-06"); r.Observed != "capability actor_token=false" {
		t.Errorf("DEL-06: observed %q, want the first unmet requirement", r.Observed)
	}
	tg = target(func(t *config.Target) { delete(t.Clients, "short_lived") })
	out = execute(t, runner.Options{Target: tg, Tests: testsFor(t, all, verdict(runner.Verdict{OK: true})), Profiles: []string{"adversarial"}})
	if r := find(t, out.Results, "ADV-11"); r.Status != catalog.Skipped || r.Observed != "capability short_lived_client=false" {
		t.Errorf("ADV-11 without clients.short_lived: %q %q", r.Status, r.Observed)
	}
}

// ADC-AC-09: a POLICY or DRAFT test that deviates is a report, not a failure.
func TestO8AC09_PolicyAndDraftDeviationsAreReports(t *testing.T) {
	run := func(id string) runFunc {
		e, _ := catalog.Lookup(id)
		return func(context.Context, *runner.Env) runner.Verdict {
			if e.Level == catalog.Policy || e.Level == catalog.Draft {
				return runner.Verdict{OK: false, Observed: "the target's own policy"}
			}
			return runner.Verdict{OK: true}
		}
	}
	out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, run)})
	reports := 0
	for _, r := range out.Results {
		switch r.Level {
		case catalog.Policy, catalog.Draft:
			reports++
			if r.Status != catalog.Report || r.Observed != "the target's own policy" {
				t.Errorf("%s (%s): %q %q, want report with the observed behaviour", r.ID, r.Level, r.Status, r.Observed)
			}
		default:
			if r.Status != catalog.Pass {
				t.Errorf("%s (%s): %q, want pass", r.ID, r.Level, r.Status)
			}
		}
	}
	if reports != 16 {
		t.Errorf("%d POLICY and DRAFT results, want 16", reports)
	}
	if n := mustFails(out.Results); n != 0 {
		t.Errorf("must_fail would be %d, want 0", n)
	}
	if code := runner.ExitCode(out.Results); code != runner.ExitOK {
		t.Errorf("exit code %d, want %d", code, runner.ExitOK)
	}
}

// ADC-AC-10: a failing MUST test gives exit code 1.
func TestO8AC10_MustFailureGivesExitCode1(t *testing.T) {
	run := func(id string) runFunc {
		return func(context.Context, *runner.Env) runner.Verdict {
			return runner.Verdict{OK: id != "CORE-02", Observed: "200 with a token"}
		}
	}
	out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, run)})
	if r := find(t, out.Results, "CORE-02"); r.Status != catalog.Fail {
		t.Errorf("CORE-02: %q, want fail", r.Status)
	}
	if n := mustFails(out.Results); n != 1 {
		t.Errorf("must_fail would be %d, want 1", n)
	}
	if code := runner.ExitCode(out.Results); code != runner.ExitMustFail {
		t.Errorf("exit code %d, want %d", code, runner.ExitMustFail)
	}
}

// ADC-AC-07: one network failure is retried once and recorded; a second one is an error, not a fail.
func TestO8AC07_NetworkFailureIsRetriedOnceThenAnError(t *testing.T) {
	var calls atomic.Int32
	flaky := rtFunc(func(*http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("connection reset by peer")
		}
		return response(200, "{}"), nil
	})
	out := execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, oneGet), Transport: flaky, Profiles: []string{"audit"}})
	if got := calls.Load(); got != 4 {
		t.Errorf("%d round trips for three tests with one failure, want 4", got)
	}
	for i, r := range out.Results {
		if r.Status != catalog.Pass {
			t.Errorf("%s: %q, want pass after the retry", r.ID, r.Status)
		}
		want := 0
		if i == 0 {
			want = 1
		}
		if r.Evidence == nil || r.Evidence.Retries != want {
			t.Errorf("%s: evidence %+v, want retries=%d", r.ID, r.Evidence, want)
		}
	}

	calls.Store(0)
	dead := rtFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("connection refused")
	})
	out = execute(t, runner.Options{Target: target(nil), Tests: testsFor(t, all, oneGet), Transport: dead, Profiles: []string{"audit"}})
	if got := calls.Load(); got != 6 {
		t.Errorf("%d round trips for three tests on a dead target, want 6 (one retry each)", got)
	}
	for _, r := range out.Results {
		if r.Status != catalog.Error {
			t.Errorf("%s: %q, want error (never fail)", r.ID, r.Status)
		}
		if r.Evidence == nil || r.Evidence.Retries != 1 || r.Evidence.ResponseStatus != 0 {
			t.Errorf("%s: evidence %+v, want retries=1 and no response status", r.ID, r.Evidence)
		}
	}
	if code := runner.ExitCode(out.Results); code != runner.ExitUnreachable {
		t.Errorf("exit code %d, want %d", code, runner.ExitUnreachable)
	}
}
