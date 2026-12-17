package bad_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/bad"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
)

const mainTimeout = 30 * time.Second

// runMain runs bad.Main to its end; stop is never closed, so a Main that starts serving times out.
func runMain(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	done := make(chan int, 1)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() { done <- bad.Main(args, &out, &errb, stop) }()
	select {
	case code = <-done:
		return code, out.String(), errb.String()
	case <-time.After(mainTimeout):
		t.Fatalf("adc-fixture %v did not return", args)
		return 0, "", ""
	}
}

func TestMainList(t *testing.T) {
	code, stdout, stderr := runMain(t, "--list")
	want := append([]string{bad.Good}, sortedKeys(expected(t))...)
	if got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n"); code != 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("adc-fixture --list: exit %d, stdout %q; want 0 and one name per line: %v", code, stdout, want)
	}
	if !strings.HasSuffix(stdout, "\n") || stderr != "" {
		t.Errorf("adc-fixture --list: stdout must end with a newline and stderr be empty (stderr %q)", stderr)
	}
}

func TestMainUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		mention string
	}{
		{[]string{"--bogus"}, "bogus"},
		{[]string{"--variant", "no-such-variant"}, "no-such-variant"},
		{[]string{"--variant", "good", "extra-argument"}, "extra-argument"},
		{[]string{"--variant"}, "variant"},
		{[]string{"--list", "extra-argument"}, "extra-argument"},
	} {
		code, stdout, stderr := runMain(t, tc.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.mention) {
			t.Errorf("adc-fixture %v: exit %d, stdout %q, stderr %q; want 2, nothing on stdout, and stderr naming %q",
				tc.args, code, stdout, stderr, tc.mention)
		}
	}
}

func TestMainUnwritableDir(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(file, "sub") // below a regular file: cannot be created
	code, stdout, stderr := runMain(t, "--dir", dir)
	if code != 2 || stdout != "" || !strings.Contains(stderr, dir) {
		t.Errorf("adc-fixture --dir %s: exit %d, stdout %q, stderr %q; want 2, nothing on stdout, stderr naming the directory",
			dir, code, stdout, stderr)
	}
}

type ready struct {
	Variant string            `json:"variant"`
	Target  string            `json:"target"`
	Env     map[string]string `json:"env"`
	Sink    string            `json:"sink"`
}

// serving is an adc-fixture that runs until stop is called.
type serving struct {
	ready ready
	line  string
	errb  *bytes.Buffer
	stop  func() int    // closes stop, waits for Main, returns its exit code; may be called twice
	rest  func() string // everything Main wrote to stdout after the ready line; call after stop
}

func serve(t *testing.T, args ...string) *serving {
	t.Helper()
	pr, pw := io.Pipe()
	errb := &bytes.Buffer{}
	stopCh := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		code := bad.Main(args, pw, errb, stopCh)
		pw.Close()
		done <- code
	}()
	s := &serving{errb: errb}
	stopped, code := false, -1
	s.stop = func() int {
		if stopped {
			return code
		}
		stopped = true
		close(stopCh)
		select {
		case code = <-done:
		case <-time.After(mainTimeout):
			t.Errorf("adc-fixture %v did not return after stop was closed", args)
		}
		return code
	}
	t.Cleanup(func() { s.stop() })

	// One reader for the whole of stdout, so Main never blocks on a write.
	lineCh, restCh := make(chan string, 1), make(chan string, 1)
	go func() {
		br := bufio.NewReader(pr)
		line, _ := br.ReadString('\n')
		lineCh <- line
		rest, _ := io.ReadAll(br)
		restCh <- string(rest)
	}()
	s.rest = func() string {
		select {
		case rest := <-restCh:
			return rest
		case <-time.After(mainTimeout):
			t.Errorf("adc-fixture %v: stdout was not closed", args)
			return ""
		}
	}
	select {
	case s.line = <-lineCh:
	case <-time.After(mainTimeout):
		t.Fatalf("adc-fixture %v printed no ready line", args)
	}
	if !strings.HasSuffix(s.line, "\n") {
		t.Fatalf("adc-fixture %v: stdout ended before a full ready line: %q (stderr %q)", args, s.line, errb.String())
	}
	if err := json.Unmarshal([]byte(s.line), &s.ready); err != nil {
		t.Fatalf("ready line is not one JSON object: %v: %q", err, s.line)
	}
	return s
}

func TestMainServes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "made", "by", "main")
	const variant = "rs-uses-prior-actor"
	s := serve(t, "--variant", variant, "--dir", dir)

	var keys map[string]json.RawMessage
	_ = json.Unmarshal([]byte(s.line), &keys)
	if !reflect.DeepEqual(sortedKeys(keys), []string{"env", "sink", "target", "variant"}) {
		t.Errorf("ready line members = %v, want env, sink, target, variant", sortedKeys(keys))
	}
	abs, _ := filepath.Abs(dir)
	if s.ready.Variant != variant || s.ready.Target != filepath.Join(abs, "target.yaml") || !loopback(s.ready.Sink) {
		t.Errorf("ready = %+v; want variant %s, target %s, a loopback sink URL", s.ready, variant, filepath.Join(abs, "target.yaml"))
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "target.yaml" {
		t.Errorf("%s holds %v (%v), want exactly target.yaml", dir, entries, err)
	}
	raw, err := os.ReadFile(s.ready.Target)
	if err != nil {
		t.Fatalf("read the target file: %v", err)
	}
	if len(s.ready.Env) != 4 {
		t.Errorf("ready env has %d entries, want 4", len(s.ready.Env))
	}
	for name, v := range s.ready.Env {
		if v == "" || bytes.Contains(raw, []byte(v)) {
			t.Errorf("the value of %s is empty or written into the target file", name)
		}
	}
	target, err := config.Load(s.ready.Target)
	if err != nil {
		t.Fatalf("config.Load(%s): %v", s.ready.Target, err)
	}
	if target.Name != "fixture-"+variant {
		t.Errorf("target name = %q, want fixture-%s", target.Name, variant)
	}
	if _, err := target.Secrets(func(name string) string { return s.ready.Env[name] }); err != nil {
		t.Errorf("Target.Secrets with the ready line's env: %v", err)
	}

	// The fixtures are up, with the variant applied.
	w := &world{t: t, target: target, env: s.ready.Env}
	subject := w.userToken("agent_a")
	t1 := w.mustHop("agent_a", subject, "agent-b")
	t2 := w.mustHop("agent_b", t1, "agent-a")
	priorB := w.mustHop("agent_a", t2, target.ResourceServers["rs_b"].Audience)
	if got := w.resource("rs_b", priorB); got.status != http.StatusOK {
		t.Errorf("rs_b under %s with prior actor agent-b: status %d, want 200", variant, got.status)
	}

	// Stop: exit 0, nothing more on stdout, listeners closed, the given directory left in place.
	if code := s.stop(); code != 0 {
		t.Errorf("exit code %d after stop, want 0 (stderr %q)", code, s.errb.String())
	}
	if rest := s.rest(); rest != "" {
		t.Errorf("stdout carries more than the ready line: %q", rest)
	}
	if res, err := httpClient.Get(target.AuthorizationServer.JWKSURI); err == nil {
		res.Body.Close()
		t.Errorf("the authorization server still answers after adc-fixture returned")
	}
	if _, err := os.Stat(s.ready.Target); err != nil {
		t.Errorf("the target file in the given --dir is gone after exit: %v", err)
	}
}

func TestMainDefaults(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	s := serve(t)
	if s.ready.Variant != bad.Good {
		t.Errorf("default variant = %q, want %s", s.ready.Variant, bad.Good)
	}
	dir := filepath.Dir(s.ready.Target)
	if !filepath.IsAbs(s.ready.Target) || filepath.Base(s.ready.Target) != "target.yaml" || filepath.Dir(dir) != tmp {
		t.Errorf("default target = %q, want <a new directory in %s>/target.yaml", s.ready.Target, tmp)
	}
	target, err := config.Load(s.ready.Target)
	if err != nil {
		t.Fatalf("config.Load(%s): %v", s.ready.Target, err)
	}
	w := &world{t: t, target: target, env: s.ready.Env}
	w.userToken("agent_b")
	if code := s.stop(); code != 0 {
		t.Errorf("exit code %d after stop, want 0", code)
	}
	// A directory adc-fixture made itself is removed on exit.
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the temporary directory %s is still there after exit (%v)", dir, err)
	}
}
