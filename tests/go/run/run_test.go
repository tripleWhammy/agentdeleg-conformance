package run_test

import (
	"context"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/cli"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

func TestLoopbackRunWritesResultsAndReports(t *testing.T) {
	out := filepath.Join(t.TempDir(), "nested", "out")
	rs := &resolver{}
	tr := &transport{}
	r := adc(cli.Deps{Resolver: rs, Transport: tr, Tests: fakeTests(t, posting(url.Values{"grant_type": {"password"}}, "200"))},
		"run", "--target", writeTarget(t, "127.0.0.1", "", nil), "--out", out)
	if r.code != runner.ExitOK {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if got, want := names(t, out), []string{"report.html", "report.md", "results.json"}; !reflect.DeepEqual(got, want) {
		t.Errorf("files in --out = %v, want %v", got, want)
	}
	doc := readDoc(t, out)
	if doc.AuthorisedBy != "loopback" {
		t.Errorf("authorised_by = %q, want loopback", doc.AuthorisedBy)
	}
	if doc.Target.Name != "unit-target" || doc.Target.Version != "1.0" || doc.Target.Kind != "authorization_server" {
		t.Errorf("target = %+v", doc.Target)
	}
	if doc.RunAt != "2027-05-10T08:00:00Z" {
		t.Errorf("run_at = %q, want the injected time in UTC", doc.RunAt)
	}
	if want := []string{catalog.Core, catalog.Delegation, catalog.Adversarial, catalog.Audit}; !reflect.DeepEqual(doc.Profiles, want) {
		t.Errorf("profiles = %v, want %v", doc.Profiles, want)
	}
	if len(doc.Results) != 30 || doc.Summary.Pass != 30 || doc.Summary.MustFail != 0 {
		t.Errorf("%d results, summary %+v; want 30 passes", len(doc.Results), doc.Summary)
	}
	if doc.Capabilities["actor_token"] != true || doc.Capabilities["revocation"] != true {
		t.Errorf("capabilities = %v", doc.Capabilities)
	}
	if tr.count() != 30 {
		t.Errorf("%d requests reached the transport, want 30 (through Deps.Transport)", tr.count())
	}
	if rs.calls.Load() != 0 {
		t.Errorf("an IP literal was looked up %d times", rs.calls.Load())
	}
	for _, want := range []string{"unit-target", "pass=30", "must_fail=0", "error=0"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout %q lacks %q", r.stdout, want)
		}
	}
	md, _ := os.ReadFile(filepath.Join(out, "report.md"))
	html, _ := os.ReadFile(filepath.Join(out, "report.html"))
	for _, text := range []string{string(md), string(html)} {
		if !strings.Contains(text, "unit-target") || !strings.Contains(text, "CORE-01") || !strings.Contains(text, "AUD-03") {
			t.Errorf("a rendered report lacks the target name or test ids")
		}
	}
}

// ADC-AC-03: a public target that is not authorised is refused before any request.
func TestO8AC03_PublicTargetIsRefusedBeforeAnyRequest(t *testing.T) {
	for name, host := range map[string]string{"host name": publicHost, "address": publicAddr} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			rs := &resolver{table: map[string]string{publicHost: publicAddr}}
			tr := &transport{}
			r := adc(cli.Deps{Resolver: rs, Transport: tr, Tests: fakeTests(t, posting(url.Values{"a": {"b"}}, "200"))},
				"run", "--target", writeTarget(t, host, "", nil), "--out", out)
			if r.code != runner.ExitRefused {
				t.Fatalf("exit %d, want %d; stderr %q", r.code, runner.ExitRefused, r.stderr)
			}
			if tr.count() != 0 {
				t.Errorf("the transport recorded %d requests, want 0", tr.count())
			}
			if !strings.Contains(r.stderr, host) {
				t.Errorf("stderr %q does not name the refused host %q", r.stderr, host)
			}
			if r.stdout != "" {
				t.Errorf("stdout %q, want nothing", r.stdout)
			}
			absent(t, out)
			if name == "host name" && rs.calls.Load() == 0 {
				t.Errorf("the host was never resolved")
			}
		})
	}
}

// ADC-AC-04: --i-am-authorized lets the run proceed, is logged, and is recorded.
func TestO8AC04_FlagAuthorisesLogsAndIsRecorded(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	rs := &resolver{table: map[string]string{publicHost: publicAddr}}
	tr := &transport{}
	r := adc(cli.Deps{Resolver: rs, Transport: tr, Tests: fakeTests(t, posting(url.Values{"a": {"b"}}, "200"))},
		"run", "--target", writeTarget(t, publicHost, "", nil), "--out", out, "--profile", "audit", "--i-am-authorized")
	if r.code != runner.ExitOK {
		t.Fatalf("exit %d, want %d; stderr %q", r.code, runner.ExitOK, r.stderr)
	}
	if !strings.Contains(r.stderr, "--i-am-authorized") || !strings.Contains(r.stderr, publicHost) {
		t.Errorf("stderr %q does not log the flag and the host", r.stderr)
	}
	doc := readDoc(t, out)
	if doc.AuthorisedBy != "flag" {
		t.Errorf("authorised_by = %q, want flag", doc.AuthorisedBy)
	}
	if len(doc.Results) != 3 || tr.count() != 3 {
		t.Errorf("%d results, %d requests; want the 3 audit tests to have run", len(doc.Results), tr.count())
	}
}

func TestAuthorizedTargetsNeedNoFlag(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	rs := &resolver{table: map[string]string{publicHost: publicAddr}}
	r := adc(cli.Deps{Resolver: rs, Transport: &transport{}, Tests: fakeTests(t, passing)},
		"run", "--target", writeTarget(t, publicHost, publicHost, nil), "--out", out)
	if r.code != runner.ExitOK {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if doc := readDoc(t, out); doc.AuthorisedBy != "authorized_targets" {
		t.Errorf("authorised_by = %q, want authorized_targets", doc.AuthorisedBy)
	}
	if strings.Contains(r.stderr, "--i-am-authorized") {
		t.Errorf("stderr %q mentions a flag that was not used", r.stderr)
	}

	// The flag on a loopback target is not what authorises the run.
	out = filepath.Join(t.TempDir(), "out")
	r = adc(cli.Deps{Resolver: rs, Transport: &transport{}, Tests: fakeTests(t, passing)},
		"run", "--target", writeTarget(t, "127.0.0.1", "", nil), "--out", out, "--i-am-authorized")
	if r.code != runner.ExitOK {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if doc := readDoc(t, out); doc.AuthorisedBy != "loopback" {
		t.Errorf("authorised_by = %q, want loopback", doc.AuthorisedBy)
	}
}

// ADC-AC-13: a literal secret in the target file is a config error that names the field.
func TestO8AC13_LiteralSecretIsAConfigErrorNamingTheField(t *testing.T) {
	const literal = "hunter2-literal-secret-value"
	cases := map[string]struct{ old, new, field string }{
		"client secret": {"agent_a: {id: agent-a, secret_env: ADC_AGENT_A_SECRET}", "agent_a: {id: agent-a, secret: " + literal + "}", "clients.agent_a.secret"},
		"user password": {"user_1: {username: user-1, password_env: ADC_USER_1_PASSWORD}", "user_1: {username: user-1, password: " + literal + "}", "users.user_1.password"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			rs := &resolver{table: map[string]string{publicHost: publicAddr}}
			tr := &transport{}
			path := writeTarget(t, publicHost, "", func(s string) string {
				if !strings.Contains(s, c.old) {
					t.Fatalf("the target template lacks %q", c.old)
				}
				return strings.Replace(s, c.old, c.new, 1)
			})
			r := adc(cli.Deps{Resolver: rs, Transport: tr, Tests: fakeTests(t, passing)}, "run", "--target", path, "--out", out, "--i-am-authorized")
			if r.code != runner.ExitUsage {
				t.Fatalf("exit %d, want %d; stderr %q", r.code, runner.ExitUsage, r.stderr)
			}
			if !strings.Contains(r.stderr, c.field) {
				t.Errorf("stderr %q does not name %q", r.stderr, c.field)
			}
			if strings.Contains(r.stderr+r.stdout, literal) {
				t.Errorf("the message repeats the secret")
			}
			if tr.count() != 0 || rs.calls.Load() != 0 {
				t.Errorf("%d requests and %d lookups before the config error, want none", tr.count(), rs.calls.Load())
			}
			absent(t, out)
		})
	}
}

func TestConfigAndUsageErrorsExit2BeforeAnyNetworkUse(t *testing.T) {
	good := writeTarget(t, "127.0.0.1", "", nil)
	missing := filepath.Join(t.TempDir(), "no-such-target.yaml")
	cases := map[string]struct {
		args   []string
		getenv func(string) string
		want   string
	}{
		"no --target":     {[]string{"run"}, nil, "--target"},
		"unknown flag":    {[]string{"run", "--target", good, "--fast"}, nil, "fast"},
		"extra argument":  {[]string{"run", "--target", good, "stray-argument"}, nil, "stray-argument"},
		"unknown profile": {[]string{"run", "--target", good, "--profile", "core,mcp-rs"}, nil, "mcp-rs"},
		"empty profile":   {[]string{"run", "--target", good, "--profile", ""}, nil, "profile"},
		"missing file":    {[]string{"run", "--target", missing}, nil, "no-such-target.yaml"},
		"secret env not set": {[]string{"run", "--target", good}, func(k string) string {
			if k == "ADC_AGENT_B_SECRET" {
				return ""
			}
			return env[k]
		}, "ADC_AGENT_B_SECRET"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tr := &transport{}
			rs := &resolver{}
			args := c.args
			if len(args) > 1 {
				args = append(args, "--out", filepath.Join(dir, "out"))
			}
			r := adc(cli.Deps{Resolver: rs, Transport: tr, Tests: fakeTests(t, passing), Getenv: c.getenv}, args...)
			if r.code != runner.ExitUsage {
				t.Errorf("exit %d, want %d", r.code, runner.ExitUsage)
			}
			if !strings.Contains(r.stderr, c.want) {
				t.Errorf("stderr %q does not mention %q", r.stderr, c.want)
			}
			if tr.count() != 0 {
				t.Errorf("%d requests were sent", tr.count())
			}
			absent(t, filepath.Join(dir, "out"))
		})
	}
}

func TestProfileFlagSelectsAndOrders(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	r := adc(cli.Deps{Transport: &transport{}, Tests: fakeTests(t, passing)},
		"run", "--target", writeTarget(t, "127.0.0.1", "", nil), "--out", out, "--profile", "audit,core")
	if r.code != runner.ExitOK {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	doc := readDoc(t, out)
	if want := []string{catalog.Core, catalog.Audit}; !reflect.DeepEqual(doc.Profiles, want) {
		t.Errorf("profiles = %v, want %v", doc.Profiles, want)
	}
	if len(doc.Results) != 12 || doc.Results[0].ID != "CORE-01" || doc.Results[11].ID != "AUD-03" {
		t.Errorf("results = %d, first %q", len(doc.Results), doc.Results[0].ID)
	}
}

func TestExitCodeFollowsTheResults(t *testing.T) {
	failing := func(id string) runFunc {
		if id == "CORE-02" {
			return func(context.Context, *runner.Env) runner.Verdict { return runner.Verdict{OK: false, Observed: "200"} }
		}
		return passing(id)
	}
	out := filepath.Join(t.TempDir(), "out")
	r := adc(cli.Deps{Transport: &transport{}, Tests: fakeTests(t, failing)}, "run", "--target", writeTarget(t, "127.0.0.1", "", nil), "--out", out)
	if r.code != runner.ExitMustFail {
		t.Fatalf("one MUST failure: exit %d, want %d; stderr %q", r.code, runner.ExitMustFail, r.stderr)
	}
	if doc := readDoc(t, out); doc.Summary.MustFail != 1 || doc.Summary.Pass != 29 {
		t.Errorf("summary = %+v, want must_fail 1 and pass 29", doc.Summary)
	}
	if !strings.Contains(r.stdout, "must_fail=1") {
		t.Errorf("stdout %q lacks must_fail=1", r.stdout)
	}

	out = filepath.Join(t.TempDir(), "out")
	r = adc(cli.Deps{Transport: &transport{fail: true}, Tests: fakeTests(t, posting(url.Values{"a": {"b"}}, "200"))},
		"run", "--target", writeTarget(t, "127.0.0.1", "", nil), "--out", out, "--profile", "core")
	if r.code != runner.ExitUnreachable {
		t.Fatalf("dead target: exit %d, want %d; stderr %q", r.code, runner.ExitUnreachable, r.stderr)
	}
	if doc := readDoc(t, out); doc.Summary.Error != 9 || doc.Summary.MustFail != 0 {
		t.Errorf("summary = %+v, want 9 errors and no failure", doc.Summary)
	}
}

// ADC-AC-05: no secret, raw token or JWT signature reaches any written file.
func TestO8AC05_NoSecretReachesAnyWrittenFile(t *testing.T) {
	const opaque = "opaque-access-token-9f8e7d6c5b4a"
	const signature = "c2lnbmF0dXJlLW11c3Qtbm90LWxlYWs"
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-1"}`)) + "."
	jwt := unsigned + signature
	form := url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token": {opaque},
		"actor_token":   {jwt},
		"client_secret": {secretA},
		"password":      {password1},
	}
	observed := "target echoed " + jwt + " and refresh_token=" + opaque + " for " + secretA
	out := filepath.Join(t.TempDir(), "out")
	r := adc(cli.Deps{Transport: &transport{}, Tests: fakeTests(t, posting(form, observed))},
		"run", "--target", writeTarget(t, "127.0.0.1", "", nil), "--out", out)
	if r.code != runner.ExitOK {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	for _, name := range []string{"results.json", "report.md", "report.html"} {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		text := string(data)
		for what, raw := range map[string]string{"an opaque token": opaque, "a JWT signature": signature, "a client secret": secretA, "a password": password1} {
			if strings.Contains(text, raw) {
				t.Errorf("%s contains %s", name, what)
			}
		}
	}
	doc := readDoc(t, out)
	ev := doc.Results[0].Evidence
	if ev == nil || !strings.Contains(ev.Request, "subject_token=sha256") || !strings.Contains(ev.Request, unsigned) {
		t.Errorf("evidence = %+v, want a hashed opaque token and a JWT with header and payload kept", ev)
	}
	if strings.Contains(r.stdout+r.stderr, secretA) || strings.Contains(r.stdout+r.stderr, opaque) {
		t.Errorf("a secret reached the terminal")
	}
}

func TestOutputProblemsExit2AndRerunsReplaceFiles(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := adc(cli.Deps{Transport: &transport{}, Tests: fakeTests(t, passing)},
		"run", "--target", writeTarget(t, "127.0.0.1", "", nil), "--out", filepath.Join(blocker, "out"))
	if r.code != runner.ExitUsage || !strings.Contains(r.stderr, "a-file") {
		t.Errorf("unwritable --out: exit %d stderr %q, want %d and the path", r.code, r.stderr, runner.ExitUsage)
	}

	out := filepath.Join(t.TempDir(), "out")
	target := writeTarget(t, "127.0.0.1", "", nil)
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "results.json"), []byte("{half a file"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		r = adc(cli.Deps{Transport: &transport{}, Tests: fakeTests(t, passing)}, "run", "--target", target, "--out", out)
		if r.code != runner.ExitOK {
			t.Fatalf("run %d: exit %d, stderr %q", i+1, r.code, r.stderr)
		}
	}
	if got, want := names(t, out), []string{"report.html", "report.md", "results.json"}; !reflect.DeepEqual(got, want) {
		t.Errorf("after a crash and two runs --out holds %v, want %v", got, want)
	}
	if doc := readDoc(t, out); len(doc.Results) != 30 {
		t.Errorf("results.json was not replaced")
	}
}

func TestDefaultOutputDirectoryIsOutSlashTargetName(t *testing.T) {
	target := writeTarget(t, "127.0.0.1", "", nil)
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(old) }()
	r := adc(cli.Deps{Transport: &transport{}, Tests: fakeTests(t, passing)}, "run", "--target", target)
	if r.code != runner.ExitOK {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if doc := readDoc(t, filepath.Join(dir, "out", "unit-target")); len(doc.Results) != 30 {
		t.Errorf("out/unit-target/results.json has %d results", len(doc.Results))
	}
}
