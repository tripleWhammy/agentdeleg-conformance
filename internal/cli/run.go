package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
	"github.com/tripleWhammy/agentdeleg-conformance/profiles"
)

// runUsage is the usage line of `adc run`.
const runUsage = "usage: adc run --target <file> [--profile core,delegation,adversarial,audit] [--out <dir>] [--i-am-authorized]"

// dialTimeout bounds connection set-up of the production transport.
const dialTimeout = 5 * time.Second

// runOptions is the parsed command line of `adc run`.
type runOptions struct {
	target     string
	profiles   []string // nil means every profile
	out        string   // "" means out/<target name>
	authorized bool
}

// runCmd is `adc run`; args are the arguments after the command name.
//
// It wires the other packages together in the contract's order: flags, target file, secrets and
// the safety interlock all come before the first request, and nothing is written to the output
// directory unless the run itself finished.
func runCmd(args []string, stdout, stderr io.Writer, d Deps) int {
	// secrets is filled in at step 3; every message after that is redacted against it.
	var secrets []string
	fail := func(code int, message string) int {
		_, _ = io.WriteString(stderr, "adc: "+oneLine(report.Redact(message, secrets))+"\n")
		return code
	}

	// 1. Flags.
	opts, err := runArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = io.WriteString(stdout, runUsage+"\n")
		return runner.ExitOK
	}
	if err != nil {
		return fail(runner.ExitUsage, "run: "+err.Error()+"; "+runUsage)
	}

	// 2. Target file.
	target, err := config.Load(opts.target)
	if err != nil {
		return fail(runner.ExitUsage, err.Error())
	}
	out := opts.out
	if out == "" {
		if out, err = defaultOut(target.Name); err != nil {
			return fail(runner.ExitUsage, err.Error())
		}
	}

	// 3. Secrets.
	getenv := d.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	values, err := target.Secrets(getenv)
	if err != nil {
		return fail(runner.ExitUsage, err.Error())
	}
	secrets = secretList(values)

	// 4. Safety interlock: the last step before any request.
	ctx := context.Background()
	var resolver safety.Resolver = net.DefaultResolver
	if d.Resolver != nil {
		resolver = d.Resolver
	}
	decision, err := safety.Check(ctx, target.Hosts(), target.AuthorizedTargets, opts.authorized, resolver, stderr)
	if err != nil {
		return fail(runner.ExitRefused, err.Error())
	}

	// 5. Run.
	tests := d.Tests
	if tests == nil {
		tests = profiles.All()
	}
	outcome, err := runner.Execute(ctx, runner.Options{
		Target:    target,
		Secrets:   values,
		Profiles:  opts.profiles,
		Tests:     tests,
		Transport: &safety.Transport{Base: baseTransport(d.Transport), Local: decision.Local},
	})
	if err != nil {
		return fail(runner.ExitUsage, err.Error())
	}

	// 6. Document.
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	doc := &report.Document{
		Schema:       report.Schema,
		SuiteVersion: report.SuiteVersion,
		Target:       report.TargetInfo{Name: target.Name, Version: target.Version, Kind: target.Kind},
		RunAt:        now().UTC().Format(time.RFC3339),
		AuthorisedBy: decision.AuthorisedBy,
		Capabilities: target.Capabilities.Map(),
		Profiles:     outcome.Profiles,
		Results:      outcome.Results,
		Summary:      report.Summarize(outcome.Results),
	}

	// 7. Write.
	if err := writeReports(out, report.Sanitize(doc, secrets), secrets); err != nil {
		return fail(runner.ExitUsage, err.Error())
	}

	// 8. Summary and exit code.
	s := doc.Summary
	_, _ = fmt.Fprintf(stdout, "adc: %s: must_fail=%d should_fail=%d pass=%d report=%d skipped=%d error=%d -> %s\n",
		oneLine(report.Redact(target.Name, secrets)), s.MustFail, s.ShouldFail, s.Pass, s.Report, s.Skipped, s.Error,
		oneLine(report.Redact(out, secrets)))
	return runner.ExitCode(doc.Results)
}

// runArgs parses the command line of `adc run`. It returns flag.ErrHelp for -h and --help.
func runArgs(args []string) (runOptions, error) {
	var opts runOptions
	var profileList string
	fs := flag.NewFlagSet("adc run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.target, "target", "", "target file")
	fs.StringVar(&profileList, "profile", "", "comma-separated profiles")
	fs.StringVar(&opts.out, "out", "", "output directory")
	fs.BoolVar(&opts.authorized, "i-am-authorized", false, "the operator is authorised to test the target")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, err
		}
		if name, ok := strings.CutPrefix(err.Error(), "flag provided but not defined: "); ok {
			return opts, fmt.Errorf("unknown flag %s", name)
		}
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if opts.target == "" {
		return opts, errors.New("--target is required")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if given["out"] && opts.out == "" {
		return opts, errors.New("--out must not be empty")
	}
	if given["profile"] {
		list, err := parseProfiles(profileList)
		if err != nil {
			return opts, err
		}
		opts.profiles = list
	}
	return opts, nil
}

// parseProfiles reads the value of --profile: catalogue profile names separated by commas.
func parseProfiles(value string) ([]string, error) {
	if strings.TrimSpace(value) == "" {
		return nil, errors.New("--profile names no profile")
	}
	var list []string
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		switch {
		case name == "":
			return nil, fmt.Errorf("--profile %q has an empty profile name", value)
		case !slices.Contains(catalog.Profiles(), name):
			return nil, fmt.Errorf("unknown profile %q in --profile (known: %s)", name, strings.Join(catalog.Profiles(), ", "))
		}
		list = append(list, name)
	}
	return list, nil
}

// defaultOut is out/<target name>. A name that is not one plain path element would put the
// reports somewhere else, so it needs an explicit --out.
func defaultOut(name string) (string, error) {
	if name == "." || name == ".." || strings.ContainsAny(name, `/\`) || filepath.Base(name) != name {
		return "", fmt.Errorf("target name %q cannot name a directory under out/; give --out", name)
	}
	return filepath.Join("out", name), nil
}

// secretList returns the secret values in a stable order.
func secretList(values map[string]string) []string {
	list := make([]string, 0, len(values))
	for _, v := range values {
		list = append(list, v)
	}
	slices.Sort(list)
	return slices.Compact(list)
}

// baseTransport is the transport under the safety caps: Deps.Transport, or a new
// *http.Transport that honours the proxy environment and gives up dialling after 5 seconds.
func baseTransport(rt http.RoundTripper) http.RoundTripper {
	if rt != nil {
		return rt
	}
	return &http.Transport{
		Proxy:       http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{Timeout: dialTimeout}).DialContext,
	}
}

// writeReports renders every file before writing any, so a rendering error leaves the directory
// as it was, then replaces results.json, report.md and report.html in that order.
func writeReports(dir string, doc *report.Document, secrets []string) error {
	results, err := report.Marshal(doc)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Join(dir, "results.json"), err)
	}
	html, err := report.HTML(doc)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Join(dir, "report.html"), err)
	}
	files := []struct {
		name string
		data []byte
	}{
		{"results.json", results},
		{"report.md", report.Markdown(doc)},
		{"report.html", html},
	}
	for _, f := range files {
		if err := report.WriteFile(filepath.Join(dir, f.name), f.data, secrets); err != nil {
			return err
		}
	}
	return nil
}

// oneLine keeps a message on one line of stderr.
func oneLine(s string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
}
