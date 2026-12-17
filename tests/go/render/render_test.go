// Black-box tests of report.md, report.html, the matrix and `adc matrix` (bead B08).
package render_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/cli"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
)

const dataDir = "../../data/matrix"

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cli.Main(args, &out, &errb, cli.Deps{})
	return code, out.String(), errb.String()
}

func sampleDoc() *report.Document {
	return &report.Document{
		Schema:       report.Schema,
		SuiteVersion: report.SuiteVersion,
		Target:       report.TargetInfo{Name: "keycloak-local", Version: "26.7", Kind: "authorization_server"},
		RunAt:        "2027-05-10T10:00:00Z",
		AuthorisedBy: "loopback",
		Capabilities: map[string]any{"actor_token": false},
		Profiles:     []string{"core", "delegation", "adversarial"},
		Results: []report.Result{
			{ID: "DEL-01", Title: "Actor recorded in act", Level: catalog.Policy, Refs: []string{"RFC8693#section-4.1"},
				Status: catalog.Skipped, Observed: "capability actor_token=false"},
			{ID: "CORE-02", Title: "Missing subject_token rejected", Level: catalog.Must, Refs: []string{"RFC8693#section-2.1"},
				Status: catalog.Pass, Observed: "400 invalid_request",
				Evidence: &report.Evidence{Request: "grant_type=x", ResponseStatus: 400}},
			{ID: "CORE-07", Title: "Unknown | target", Level: catalog.Should, Refs: []string{"RFC8693#section-2.2.2"},
				Status: catalog.Fail, Observed: "200 with a|b\r\nsecond line\n<script>alert(1)</script> & more",
				Evidence: &report.Evidence{Request: "grant_type=x", ResponseStatus: 200}},
			{ID: "ADV-10", Title: "act chain deeper than the limit", Level: catalog.Draft, Refs: []string{"RFC8693#section-4.1"},
				Draft: "actor-profile", Status: catalog.Report, Observed: "no limit up to depth 16"},
			{ID: "CORE-01", Title: "Valid exchange", Level: catalog.Must, Refs: []string{"RFC8693#section-2.2.1"},
				Status: catalog.Pass, Observed: "200"},
		},
		Summary: report.Summary{ShouldFail: 1, Pass: 2, Report: 1, Skipped: 1},
	}
}

// table returns the cells of every Markdown table row in text (separator rows left out).
func table(text string) [][]string {
	var rows [][]string
	sep := regexp.MustCompile(`^\|(\s*:?-+:?\s*\|)+$`)
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "|") || sep.MatchString(line) {
			continue
		}
		line = strings.ReplaceAll(line, `\|`, "\x00")
		parts := strings.Split(strings.Trim(line, "|"), "|")
		for i := range parts {
			parts[i] = strings.ReplaceAll(strings.TrimSpace(parts[i]), "\x00", `\|`)
		}
		rows = append(rows, parts)
	}
	return rows
}

func hasLine(text, want string) bool {
	for _, l := range strings.Split(text, "\n") {
		if l == want {
			return true
		}
	}
	return false
}

func TestMarkdownReport(t *testing.T) {
	text := string(report.Markdown(sampleDoc()))
	if !strings.HasPrefix(text, "# Conformance report: keycloak-local\n") {
		t.Fatalf("report.md starts %.60q", text)
	}
	if !strings.HasSuffix(text, "\n") || strings.HasSuffix(text, "\n\n") {
		t.Errorf("report.md does not end with exactly one newline")
	}
	for _, l := range []string{
		"- Version: 26.7",
		"- Kind: authorization_server",
		"- Run at: 2027-05-10T10:00:00Z",
		"- Authorised by: loopback",
		"- Profiles: core, delegation, adversarial",
		"- Suite version: 0.1.0",
		"## Summary",
		"| must_fail | should_fail | pass | report | skipped | error |",
		"| 0 | 1 | 2 | 1 | 1 | 0 |",
		"## Results",
		"| Id | Title | Level | Status | Observed |",
	} {
		if !hasLine(text, l) {
			t.Errorf("report.md lacks the line %q", l)
		}
	}
	results := text[strings.Index(text, "## Results")+1:]
	rows := table(results)
	want := [][]string{
		{"Id", "Title", "Level", "Status", "Observed"},
		{"DEL-01", "Actor recorded in act", "POLICY", "skipped", "capability actor_token=false"},
		{"CORE-02", "Missing subject_token rejected", "MUST", "pass", "400 invalid_request"},
		{"CORE-07", `Unknown \| target`, "SHOULD", "fail", `200 with a\|b second line &lt;script&gt;alert(1)&lt;/script&gt; & more`},
		{"ADV-10", "act chain deeper than the limit", "DRAFT (draft:actor-profile)", "report", "no limit up to depth 16"},
		{"CORE-01", "Valid exchange", "MUST", "pass", "200"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("results table:\n got %q\nwant %q", rows, want)
	}
	if strings.Contains(text, "<script>") {
		t.Errorf("report.md carries raw HTML from the target")
	}
	// a value from the document cannot break out of the heading
	odd := sampleDoc()
	odd.Target.Name = "evil\n# Injected <b>"
	if got := string(report.Markdown(odd)); !strings.HasPrefix(got, "# Conformance report: evil # Injected &lt;b&gt;\n") {
		t.Errorf("the target name is not escaped in the heading: %.80q", got)
	}
	// no results: the header row only
	none := sampleDoc()
	none.Results, none.Summary = nil, report.Summary{}
	if rows := table(string(report.Markdown(none))); len(rows) != 3 || !hasLine(string(report.Markdown(none)), "| 0 | 0 | 0 | 0 | 0 | 0 |") {
		t.Errorf("report.md of a run with no result has %d table rows, want 3 (two headers, one summary row)", len(rows))
	}
	if !bytes.Equal(report.Markdown(sampleDoc()), report.Markdown(sampleDoc())) {
		t.Errorf("Markdown is not deterministic")
	}
	if got := report.Markdown(nil); len(got) != 0 {
		t.Errorf("Markdown(nil) = %q, want nothing", got)
	}
}

func TestHTMLReport(t *testing.T) {
	doc := sampleDoc()
	data, err := report.HTML(doc)
	if err != nil {
		t.Fatalf("HTML: %v", err)
	}
	text := string(data)
	if !strings.HasPrefix(text, "<!DOCTYPE html>") {
		t.Errorf("report.html starts %.40q", text)
	}
	if !strings.Contains(text, "<title>Conformance report: keycloak-local</title>") {
		t.Errorf("report.html has no <title> with the target name")
	}
	low := strings.ToLower(text)
	for _, banned := range []string{"<script", "<link", "<img", "<iframe", " src=", "@import", "url("} {
		if strings.Contains(low, banned) {
			t.Errorf("report.html is not self-contained and script-free: it contains %q", banned)
		}
	}
	if !strings.Contains(text, "&lt;script&gt;alert(1)&lt;/script&gt; &amp; more") {
		t.Errorf("the observed text is not escaped")
	}
	for status, n := range map[string]int{"pass": 2, "fail": 1, "report": 1, "skipped": 1, "error": 0} {
		if got := strings.Count(text, `class="status-`+status+`"`); got != n {
			t.Errorf("%d rows with class status-%s, want %d", got, status, n)
		}
	}
	if got := strings.Count(text, "<tr class=\"status-"); got != 5 {
		t.Errorf("%d result rows (<tr class=\"status-...\">), want 5", got)
	}
	for _, w := range []string{"DEL-01", "Actor recorded in act", "POLICY", "capability actor_token=false", "Unknown | target",
		"draft:actor-profile", "26.7", "authorization_server", "2027-05-10T10:00:00Z", "loopback", "0.1.0"} {
		if !strings.Contains(text, w) {
			t.Errorf("report.html lacks %q", w)
		}
	}
	if !(strings.Index(text, "DEL-01") < strings.Index(text, "CORE-02") && strings.Index(text, "CORE-02") < strings.Index(text, "ADV-10")) {
		t.Errorf("result rows are not in document order")
	}
	// a hostile value cannot leave its attribute or element
	evil := sampleDoc()
	evil.Results[0].Status = `pass" onmouseover="alert(1)`
	evil.Results[0].ID = "</td><script>x</script>"
	evil.Target.Name = "</title><script>y</script>"
	data, err = report.HTML(evil)
	if err != nil {
		t.Fatalf("HTML(hostile document): %v", err)
	}
	if low := strings.ToLower(string(data)); strings.Contains(low, "<script") || strings.Contains(low, `" onmouseover="`) {
		t.Errorf("report.html lets a value break out of its place")
	}
	again, _ := report.HTML(sampleDoc())
	first, _ := report.HTML(sampleDoc())
	if !bytes.Equal(again, first) {
		t.Errorf("HTML is not deterministic")
	}
	if _, err := report.HTML(nil); err == nil {
		t.Errorf("HTML(nil) = nil error")
	}
}

// copyData copies tests/data/matrix/<from>/results.json to <dir>/<to>/results.json.
func copyData(t *testing.T, dir, from, to string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dataDir, from, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, to, "results.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	copyData(t, dir, "beta", "a-second")
	copyData(t, dir, "alpha", "z-first")
	copyData(t, dir, "alpha", "m-again")
	write(t, filepath.Join(dir, "notes", "readme.txt"), "no results here")
	write(t, filepath.Join(dir, "stray.json"), "{not json")
	write(t, filepath.Join(dir, "results.json"), "{not json")
	write(t, filepath.Join(dir, "deep", "er", "results.json"), "{not json")

	docs, err := report.LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	var got []string
	for _, d := range docs {
		got = append(got, d.Target.Name)
	}
	// by target name, then by directory name (m-again before z-first)
	if want := []string{"alpha-as", "alpha-as", "beta-as"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadDir order %v, want %v", got, want)
	}
	if len(docs[0].Results) != 9 || len(docs[2].Results) != 8 || docs[2].Summary.ShouldFail != 1 {
		t.Errorf("documents were not read in full")
	}

	// errors
	if _, err := report.LoadDir(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadDir(missing directory) = %v, want an error wrapping fs.ErrNotExist", err)
	}
	if _, err := report.LoadDir(filepath.Join(dir, "stray.json")); err == nil || strings.Contains(err.Error(), "not implemented") {
		t.Errorf("LoadDir(a file) = %v, want an error", err)
	}
	empty := filepath.Join(dir, "notes")
	if _, err := report.LoadDir(empty); err == nil || !strings.Contains(err.Error(), "no results.json") || !strings.Contains(err.Error(), empty) {
		t.Errorf("LoadDir(directory without results) = %v, want an error saying \"no results.json\" and the directory", err)
	}
	broken := filepath.Join(dir, "broken", "results.json")
	write(t, broken, `{"schema": "nope"}`)
	_, err = report.LoadDir(dir)
	if !errors.Is(err, report.ErrInvalid) || !strings.Contains(err.Error(), broken) {
		t.Errorf("LoadDir with an invalid file = %v, want ErrInvalid naming %s", err, broken)
	}
}

func matrixDocs() []*report.Document {
	r := func(id string, level catalog.Level, status catalog.Status) report.Result {
		return report.Result{ID: id, Title: id, Level: level, Refs: []string{"x"}, Status: status}
	}
	doc := func(name string, results ...report.Result) *report.Document {
		d := sampleDoc()
		d.Target.Name, d.Results = name, results
		return d
	}
	return []*report.Document{
		doc("alpha",
			r("CORE-02", catalog.Must, catalog.Pass), r("AUD-01", catalog.Policy, catalog.Report),
			r("CORE-07", catalog.Should, catalog.Fail), r("ZZZ-01", catalog.Policy, catalog.Pass),
			r("ADV-10", catalog.Draft, catalog.Report), r("CORE-01", catalog.Must, catalog.Fail),
			r("XTR-02", catalog.Must, catalog.Pass), r("XTR-01", catalog.Must, catalog.Error)),
		doc("beta <b>",
			r("CORE-01", catalog.Must, catalog.Pass), r("DEL-03", catalog.Policy, catalog.Skipped),
			r("CORE-07", catalog.Should, catalog.Pass), r("ADV-10", catalog.Draft, catalog.Error)),
		// the same target name again; its CORE-01 claims a level the catalogue does not give it
		doc("alpha", r("CORE-01", catalog.Policy, catalog.Pass)),
	}
}

var matrixWant = [][]string{
	{"Test", "Level", "alpha", "beta &lt;b&gt;", "alpha #2"},
	{"CORE-01", "MUST", "fail", "pass", "pass"},
	{"CORE-02", "MUST", "pass", "-", "-"},
	{"XTR-01", "MUST", "error", "-", "-"},
	{"XTR-02", "MUST", "pass", "-", "-"},
	{"CORE-07", "SHOULD", "fail", "pass", "-"},
	{"DEL-03", "POLICY", "-", "skipped", "-"},
	{"AUD-01", "POLICY", "report", "-", "-"},
	{"ZZZ-01", "POLICY", "pass", "-", "-"},
	{"ADV-10", "DRAFT", "report", "error", "-"},
}

func TestMatrixMarkdown(t *testing.T) {
	data, err := report.Matrix(matrixDocs(), "md")
	if err != nil {
		t.Fatalf("Matrix: %v", err)
	}
	text := string(data)
	lines := strings.Split(text, "\n")
	if lines[0] != `| Test | Level | alpha | beta &lt;b&gt; | alpha #2 |` || lines[1] != "|---|---|---|---|---|" {
		t.Errorf("matrix header:\n%s\n%s", lines[0], lines[1])
	}
	if got := table(text); !reflect.DeepEqual(got, matrixWant) {
		t.Errorf("matrix:\n got %q\nwant %q", got, matrixWant)
	}
	if !strings.HasSuffix(text, "|\n") || strings.HasSuffix(text, "\n\n") || len(lines) != len(matrixWant)+2 {
		t.Errorf("matrix is not exactly the table followed by one newline (%d lines)", len(lines))
	}
	again, _ := report.Matrix(matrixDocs(), "md")
	if !bytes.Equal(again, data) {
		t.Errorf("Matrix is not deterministic")
	}
	// errors
	for _, format := range []string{"", "MD", "csv", "markdown"} {
		if out, err := report.Matrix(matrixDocs(), format); err == nil || out != nil || !strings.Contains(err.Error(), "format") {
			t.Errorf("Matrix(format %q) = %d bytes, %v; want an error about the format", format, len(out), err)
		}
	}
	for name, docs := range map[string][]*report.Document{"nil": nil, "empty": {}, "a nil document": {sampleDoc(), nil}} {
		if out, err := report.Matrix(docs, "md"); err == nil || out != nil || strings.Contains(err.Error(), "not implemented") {
			t.Errorf("Matrix(%s) = %d bytes, %v; want an error", name, len(out), err)
		}
	}
}

func TestMatrixHTML(t *testing.T) {
	data, err := report.Matrix(matrixDocs(), "html")
	if err != nil {
		t.Fatalf("Matrix(html): %v", err)
	}
	text := string(data)
	if !strings.HasPrefix(text, "<!DOCTYPE html>") || strings.Count(text, "<table") != 1 {
		t.Errorf("matrix.html is not one HTML5 document with one table")
	}
	if strings.Contains(text, "<b>") || !strings.Contains(text, "<th>beta &lt;b&gt;</th>") {
		t.Errorf("the target name is not escaped in its <th>")
	}
	for _, th := range []string{"<th>Test</th>", "<th>Level</th>", "<th>alpha</th>", "<th>alpha #2</th>"} {
		if !strings.Contains(text, th) {
			t.Errorf("matrix.html lacks %s", th)
		}
	}
	if got := strings.Count(text, "<tr"); got != len(matrixWant) {
		t.Errorf("%d <tr>, want %d", got, len(matrixWant))
	}
	last := -1
	for _, row := range matrixWant[1:] {
		i := strings.Index(text, "<td>"+row[0]+"</td>")
		if i < 0 || i < last {
			t.Errorf("row %s is missing or out of order", row[0])
		}
		last = i
	}
	for status, n := range map[string]int{"pass": 6, "fail": 2, "report": 2, "skipped": 1, "error": 2} {
		if got := strings.Count(text, `<td class="status-`+status+`">`+status+`</td>`); got != n {
			t.Errorf("%d cells for %s, want %d", got, status, n)
		}
	}
	if got := strings.Count(text, "<td>-</td>"); got != 14 {
		t.Errorf("%d empty cells (<td>-</td>), want 14", got)
	}
	if low := strings.ToLower(text); strings.Contains(low, "<script") || strings.Contains(low, " src=") || strings.Contains(low, "<link") {
		t.Errorf("matrix.html is not self-contained and script-free")
	}
}

func TestMatrixCommand(t *testing.T) {
	dir := t.TempDir()
	copyData(t, dir, "alpha", "alpha")
	copyData(t, dir, "beta", "beta")
	docs, err := report.LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	wantMD, _ := report.Matrix(docs, "md")
	wantHTML, _ := report.Matrix(docs, "html")
	if len(wantMD) == 0 || len(wantHTML) == 0 {
		t.Fatalf("Matrix gives nothing yet")
	}
	for _, c := range []struct {
		args []string
		want []byte
	}{
		{[]string{"matrix", dir}, wantMD},
		{[]string{"matrix", dir, "--format", "md"}, wantMD},
		{[]string{"matrix", dir, "--format", "html"}, wantHTML},
		{[]string{"matrix", "--format", "html", dir}, wantHTML},
		{[]string{"matrix", "--format=html", dir}, wantHTML},
		{[]string{"matrix", dir, "--format=md"}, wantMD},
	} {
		code, stdout, stderr := runCLI(c.args...)
		if code != 0 || stderr != "" || stdout != string(c.want) {
			t.Errorf("adc %v: exit %d, stderr %q, stdout %d bytes (want %d)", c.args[1:], code, stderr, len(stdout), len(c.want))
		}
	}
	empty := t.TempDir()
	broken := t.TempDir()
	write(t, filepath.Join(broken, "x", "results.json"), "{}")
	for _, args := range [][]string{
		{"matrix"},
		{"matrix", dir, dir},
		{"matrix", dir, "--format", "csv"},
		{"matrix", dir, "--format"},
		{"matrix", dir, "--bogus"},
		{"matrix", filepath.Join(dir, "missing")},
		{"matrix", empty},
		{"matrix", broken},
		{"matrix", ""},
	} {
		code, stdout, stderr := runCLI(args...)
		if code != 2 || stdout != "" || !strings.HasPrefix(stderr, "adc matrix: ") || strings.Contains(stderr, "not implemented") {
			t.Errorf("adc %v: exit %d, stdout %d bytes, stderr %q; want 2, nothing, a message starting \"adc matrix: \"",
				args[1:], code, len(stdout), stderr)
		}
	}
}

// ADC-AC-12: two stored results.json files from different targets, through `adc matrix`, give a
// Markdown table of tests by targets with the status per cell, MUST rows first.
func TestO8AC12_MatrixOfTwoTargets(t *testing.T) {
	dir := t.TempDir()
	copyData(t, dir, "beta", "run-beta")
	copyData(t, dir, "alpha", "run-alpha")
	code, stdout, stderr := runCLI("matrix", dir)
	if code != 0 {
		t.Fatalf("adc matrix: exit %d, stderr %q", code, stderr)
	}
	want := [][]string{
		{"Test", "Level", "alpha-as", "beta-as"},
		{"CORE-01", "MUST", "pass", "pass"},
		{"CORE-02", "MUST", "fail", "pass"},
		{"DEL-07", "MUST", "pass", "fail"},
		{"ADV-05", "MUST", "pass", "skipped"},
		{"CORE-07", "SHOULD", "pass", "fail"},
		{"DEL-06", "POLICY", "skipped", "pass"},
		{"ADV-08", "POLICY", "report", "pass"},
		{"AUD-01", "POLICY", "error", "-"},
		{"ADV-10", "DRAFT", "report", "pass"},
	}
	got := table(stdout)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("matrix:\n got %q\nwant %q", got, want)
	}
	seenOther := false
	for _, row := range got[1:] {
		if row[1] != "MUST" {
			seenOther = true
		} else if seenOther {
			t.Errorf("MUST row %s comes after a non-MUST row", row[0])
		}
	}
}
