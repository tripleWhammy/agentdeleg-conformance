// Black-box tests of cli.Main's dispatch and of the repository's standing files (bead B01).
package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/cli"
)

const root = "../../.."

// ciWorkflow is where the pull-request workflow lives: ci/github/ci.yml in the factory, and
// .github/workflows/ci.yml in a published copy, which installs it there and drops ci/.
func ciWorkflow() string {
	if _, err := os.Stat(filepath.Join(root, "ci")); err == nil {
		return "ci/github/ci.yml"
	}
	return ".github/workflows/ci.yml"
}

var usageLines = []string{
	"adc run --target <file> [--profile core,delegation,adversarial,audit] [--out <dir>] [--i-am-authorized]",
	"adc matrix <results-dir> [--format md|html]",
	"adc catalog [--format md|json]",
}

func run(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = cli.Main(args, &out, &errb, cli.Deps{})
	return code, out.String(), errb.String()
}

// hasLine reports whether text has a line that, trimmed, equals want.
func hasLine(text, want string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

func checkUsage(t *testing.T, text string) {
	t.Helper()
	for _, l := range usageLines {
		if !hasLine(text, l) {
			t.Errorf("usage lacks the line %q; got:\n%s", l, text)
		}
	}
	// one line per exit code, each beginning with the code
	for _, c := range []string{"0", "1", "2", "3", "4"} {
		re := regexp.MustCompile(`(?m)^\s*` + c + `\s+\S`)
		if !re.MatchString(text) {
			t.Errorf("usage has no line for exit code %s; got:\n%s", c, text)
		}
	}
}

func TestNoArgumentsPrintsUsageOnStderr(t *testing.T) {
	for _, args := range [][]string{nil, {}} {
		code, stdout, stderr := run(args...)
		if code != 2 {
			t.Errorf("Main(%v) = %d, want 2", args, code)
		}
		if stdout != "" {
			t.Errorf("Main(%v) wrote to stdout: %q", args, stdout)
		}
		checkUsage(t, stderr)
	}
}

func TestHelpPrintsUsageOnStdout(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help"} {
		code, stdout, stderr := run(arg)
		if code != 0 {
			t.Errorf("Main(%q) = %d, want 0", arg, code)
		}
		if stderr != "" {
			t.Errorf("Main(%q) wrote to stderr: %q", arg, stderr)
		}
		checkUsage(t, stdout)
	}
	// later arguments do not matter
	if code, stdout, _ := run("help", "run"); code != 0 || !hasLine(stdout, usageLines[0]) {
		t.Errorf("Main(help run) = %d, stdout %q", code, stdout)
	}
}

func TestUnknownCommand(t *testing.T) {
	for _, arg := range []string{"bogus", "", "RUN", "--version", "-", "--", "catalogue", "run\x00", strings.Repeat("x", 70000)} {
		code, stdout, stderr := run(arg, "extra")
		if code != 2 {
			t.Errorf("Main(%.20q) = %d, want 2", arg, code)
		}
		if stdout != "" {
			t.Errorf("Main(%.20q) wrote to stdout", arg)
		}
		first := strings.SplitN(stderr, "\n", 2)[0]
		if want := `adc: unknown command "` + arg + `"`; first != want {
			t.Errorf("Main(%.20q): first stderr line %.60q, want %.60q", arg, first, want)
		}
		checkUsage(t, stderr)
	}
}

// The three commands are handed to their own functions: whatever those print, it is never the
// unknown-command message, the usage text or Main's own placeholder.
func TestCommandsAreDispatched(t *testing.T) {
	cases := [][]string{
		{"run"},
		{"matrix"},
		{"catalog", "--format", "no-such-format"},
	}
	for _, args := range cases {
		code, _, stderr := run(args...)
		if code != 2 {
			t.Errorf("Main(%v) = %d, want 2 (a usage error of the command itself)", args, code)
		}
		if stderr == "" {
			t.Errorf("Main(%v) wrote nothing to stderr", args)
		}
		if strings.Contains(stderr, "unknown command") {
			t.Errorf("Main(%v) was not dispatched: %q", args, stderr)
		}
		if strings.HasPrefix(stderr, "adc: not implemented") {
			t.Errorf("Main(%v) is still the skeleton stub: %q", args, stderr)
		}
	}
}

func TestMainNeverPanics(t *testing.T) {
	lists := [][]string{
		nil, {""}, {"", ""}, {"help", ""}, {"-h", "-h", "-h"}, {"--help=1"}, {"\n"}, {" run"},
		{"run", "--"}, {"matrix", "", ""}, {"catalog", "--format"}, {"catalog", "\xff\xfe"},
	}
	codes := map[int]bool{}
	for _, args := range lists {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("Main(%q) panicked: %v", args, r)
				}
			}()
			code, _, _ := run(args...)
			codes[code] = true
			if code < 0 || code > 4 {
				t.Errorf("Main(%q) = %d, outside 0..4", args, code)
			}
		}()
	}
	if !codes[0] {
		t.Errorf("no argument list gave exit 0 (help, with an empty second argument, must)")
	}
}

func readRoot(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(b)
}

func mustContain(t *testing.T, name, text string, wants ...string) {
	t.Helper()
	low := strings.ToLower(text)
	for _, w := range wants {
		if !strings.Contains(low, strings.ToLower(w)) {
			t.Errorf("%s does not mention %q", name, w)
		}
	}
}

func TestLicenseIsApache2(t *testing.T) {
	text := readRoot(t, "LICENSE")
	for _, w := range []string{
		"Apache License", "Version 2.0, January 2004", "http://www.apache.org/licenses/",
		"TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION", "9. Accepting Warranty or Additional Liability",
		"END OF TERMS AND CONDITIONS",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("LICENSE lacks %q", w)
		}
	}
	if len(text) < 9000 {
		t.Errorf("LICENSE is %d bytes: not the full Apache License 2.0 text", len(text))
	}
}

func TestReadme(t *testing.T) {
	text := readRoot(t, "README.md")
	if !strings.HasPrefix(text, "# agentdeleg-conformance\n") {
		t.Errorf("README.md does not start with the title line")
	}
	mustContain(t, "README.md", text, "adc", "RFC 8693", "authorised to test", "docs/", "Apache-2.0")
	if len(strings.Fields(text)) < 60 {
		t.Errorf("README.md is too short to say what adc is")
	}
}

func TestContributing(t *testing.T) {
	text := readRoot(t, "CONTRIBUTING.md")
	mustContain(t, "CONTRIBUTING.md", text, "go test -race ./...", "gofmt", "go vet", "issue first", "AI")
}

func TestSecurityPolicy(t *testing.T) {
	text := readRoot(t, "SECURITY.md")
	mustContain(t, "SECURITY.md", text, "private vulnerability reporting", "third-party", "SECURITY.md", "before")
}

func TestChangelog(t *testing.T) {
	text := readRoot(t, "CHANGELOG.md")
	if !strings.HasPrefix(text, "# Changelog") {
		t.Errorf("CHANGELOG.md does not start with \"# Changelog\"")
	}
	if !hasLine(text, "## [Unreleased]") {
		t.Errorf("CHANGELOG.md has no \"## [Unreleased]\" section")
	}
	mustContain(t, "CHANGELOG.md", text, "Keep a Changelog")
}

func TestGolangciConfigIsAMap(t *testing.T) {
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(readRoot(t, ".golangci.yml")), &cfg); err != nil {
		t.Fatalf(".golangci.yml: %v", err)
	}
	if len(cfg) == 0 {
		t.Errorf(".golangci.yml is empty")
	}
}

var (
	emailRE       = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
	attributionRE = regexp.MustCompile(`(?mi)^\s*(co-authored-by|signed-off-by)\s*:|generated with \[|🤖`)
)

func TestStandingFilesCarryNoAddressOrAttribution(t *testing.T) {
	for _, name := range []string{
		"LICENSE", "README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", ".golangci.yml", ciWorkflow(),
	} {
		text := readRoot(t, name)
		if m := emailRE.FindString(text); m != "" {
			t.Errorf("%s contains an e-mail address", name)
		}
		if m := attributionRE.FindString(text); m != "" {
			t.Errorf("%s contains an attribution line: %q", name, m)
		}
	}
}

// collect gathers the string values of every map key named key, at any depth.
func collect(node any, key string, into *[]string) {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if s, ok := val.(string); ok && k == key {
				*into = append(*into, s)
			}
			collect(val, key, into)
		}
	case []any:
		for _, val := range v {
			collect(val, key, into)
		}
	}
}

func TestO8AC16_PullRequestWorkflow(t *testing.T) {
	path := ciWorkflow()
	if _, err := os.Stat(filepath.Join(root, ".github", "workflows")); err == nil && path == "ci/github/ci.yml" {
		t.Errorf(".github/workflows/ exists: workflows are installed by the operator, the file lives in ci/github/")
	}
	var wf map[string]any
	if err := yaml.Unmarshal([]byte(readRoot(t, path)), &wf); err != nil {
		t.Fatalf("%s: %v", path, err)
	}

	// the only trigger is pull_request
	var triggers []string
	switch on := wf["on"].(type) {
	case string:
		triggers = []string{on}
	case []any:
		for _, v := range on {
			s, _ := v.(string)
			triggers = append(triggers, s)
		}
	case map[string]any:
		for k := range on {
			triggers = append(triggers, k)
		}
	default:
		t.Fatalf("ci.yml: \"on\" is %T", wf["on"])
	}
	if len(triggers) != 1 || triggers[0] != "pull_request" {
		t.Errorf("ci.yml triggers = %v, want only pull_request", triggers)
	}

	// read-only token
	perms, _ := wf["permissions"].(map[string]any)
	if len(perms) != 1 || perms["contents"] != "read" {
		t.Errorf("ci.yml top-level permissions = %v, want exactly contents: read", wf["permissions"])
	}

	// every action pinned to a commit SHA
	var uses []string
	collect(wf, "uses", &uses)
	if len(uses) == 0 {
		t.Errorf("ci.yml uses no action (it needs at least a checkout and a Go set-up)")
	}
	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	for _, u := range uses {
		if !pinned.MatchString(u) {
			t.Errorf("ci.yml: %q is not pinned to a 40-character commit SHA", u)
		}
	}

	// the checks the pull request must pass
	var runs []string
	collect(wf, "run", &runs)
	all := strings.Join(runs, "\n")
	for _, cmd := range []string{
		"gofmt -l .",
		"go vet ./...",
		"golangci-lint run",
		"go test -race ./...",
		"go run ./cmd/adc catalog --format md | diff - docs/test-catalog.md",
	} {
		if !strings.Contains(all, cmd) {
			t.Errorf("ci.yml has no run step with %q", cmd)
		}
	}
}
