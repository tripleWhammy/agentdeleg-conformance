package runner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
)

// profileStarter is implemented by a transport that keeps a per-profile request budget.
type profileStarter interface{ NextProfile() }

// plan is a checked run: the profiles in catalogue order and the test for each catalogue id.
type plan struct {
	profiles []string
	tests    map[string]Test
}

// execute implements Execute.
func execute(ctx context.Context, o Options) (*Outcome, error) {
	p, err := check(o)
	if err != nil {
		return nil, err
	}
	out := &Outcome{Profiles: p.profiles, Results: []report.Result{}}
	for _, profile := range p.profiles {
		if s, ok := o.Transport.(profileStarter); ok {
			s.NextProfile()
		}
		for _, e := range catalog.ByProfile(profile) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			out.Results = append(out.Results, runOne(ctx, o, e, p.tests[e.ID]))
		}
	}
	return out, nil
}

// check validates the plan before any test runs.
func check(o Options) (*plan, error) {
	if o.Target == nil {
		return nil, errors.New("runner: no target")
	}
	selected := map[string]bool{}
	for _, name := range o.Profiles {
		if !slices.Contains(catalog.Profiles(), name) {
			return nil, fmt.Errorf("runner: unknown profile %q", name)
		}
		selected[name] = true
	}
	p := &plan{tests: make(map[string]Test, len(o.Tests))}
	for _, name := range catalog.Profiles() {
		if len(o.Profiles) == 0 || selected[name] {
			p.profiles = append(p.profiles, name)
		}
	}
	for _, t := range o.Tests {
		if _, ok := catalog.Lookup(t.ID); !ok {
			return nil, fmt.Errorf("runner: test %q is not in the catalogue", t.ID)
		}
		if _, dup := p.tests[t.ID]; dup {
			return nil, fmt.Errorf("runner: test %q is given twice", t.ID)
		}
		if t.Run == nil {
			return nil, fmt.Errorf("runner: test %q has no Run", t.ID)
		}
		p.tests[t.ID] = t
	}
	for _, profile := range p.profiles {
		for _, e := range catalog.ByProfile(profile) {
			if _, ok := p.tests[e.ID]; !ok {
				return nil, fmt.Errorf("runner: catalogue entry %s has no test", e.ID)
			}
		}
	}
	return p, nil
}

// runOne runs or skips one entry and maps what it saw to a result.
func runOne(ctx context.Context, o Options, e catalog.Entry, t Test) report.Result {
	r := report.Result{ID: e.ID, Title: e.Title, Level: e.Level, Refs: e.Refs}
	if e.Level == catalog.Draft {
		r.Draft = strings.TrimPrefix(e.Draft, "draft:")
	}
	for _, req := range e.Requires {
		if !o.Target.Supports(req) {
			r.Status = catalog.Skipped
			r.Observed = "capability " + req + "=false"
			return r
		}
	}
	client := &Client{Transport: o.Transport, Timeout: o.Timeout}
	env := &Env{Target: o.Target, Secrets: o.Secrets, HTTP: client}
	v := call(ctx, t, env)
	r.Evidence = client.Evidence()
	r.Status, r.Observed = status(e.Level, v)
	return r
}

// call runs a test and turns a panic into an error verdict.
func call(ctx context.Context, t Test, env *Env) (v Verdict) {
	defer func() {
		if p := recover(); p != nil {
			v = Verdict{Err: fmt.Errorf("panic: %v", p)}
		}
	}()
	return t.Run(ctx, env)
}

// status applies shared.md section 4.
func status(level catalog.Level, v Verdict) (catalog.Status, string) {
	switch {
	case v.Err != nil:
		return catalog.Error, v.Err.Error()
	case v.OK:
		return catalog.Pass, v.Observed
	case level == catalog.Must || level == catalog.Should:
		return catalog.Fail, v.Observed
	default:
		return catalog.Report, v.Observed
	}
}

// exitCode implements ExitCode.
func exitCode(results []report.Result) int {
	errored, onlyErrorOrSkip, mustFail := false, true, false
	for _, r := range results {
		switch r.Status {
		case catalog.Error:
			errored = true
		case catalog.Skipped:
		default:
			onlyErrorOrSkip = false
		}
		if r.Level == catalog.Must && r.Status == catalog.Fail {
			mustFail = true
		}
	}
	switch {
	case errored && onlyErrorOrSkip:
		return ExitUnreachable
	case mustFail:
		return ExitMustFail
	}
	return ExitOK
}
