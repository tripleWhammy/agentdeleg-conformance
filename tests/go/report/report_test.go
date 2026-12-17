// Black-box tests of results.json v1: summary, redaction, validation and atomic writes (bead B07).
package report_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
)

// h12 is the redacted form of a secret: sha256: plus the first 12 hex characters of its SHA-256.
func h12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])[:12]
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// jwtParts returns a JWT and the same token without its signature.
func jwtParts(payload string) (full, stripped string) {
	stripped = b64(`{"alg":"RS256","typ":"JWT"}`) + "." + b64(payload) + "."
	return stripped + "c2lnbmF0dXJlLWJ5dGVzLW9mLXRoZS10b2tlbg", stripped
}

const password = "correct horse battery staple"

// clientSecret is made up for each test run: nothing secret-shaped is written in this file.
var clientSecret = func() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "client-" + hex.EncodeToString(b)
}()

func validDoc() *report.Document {
	return &report.Document{
		Schema:       report.Schema,
		SuiteVersion: report.SuiteVersion,
		Target:       report.TargetInfo{Name: "keycloak-local", Version: "26.7", Kind: "authorization_server"},
		RunAt:        "2027-05-10T10:00:00Z",
		AuthorisedBy: "loopback",
		Capabilities: map[string]any{"actor_token": false, "resource_param": false, "may_act": true, "max_act_depth": float64(4)},
		Profiles:     []string{"core", "delegation", "adversarial"},
		Results: []report.Result{
			{
				ID: "CORE-02", Title: "Missing subject_token rejected", Level: catalog.Must,
				Refs:   []string{"RFC8693#section-2.1", "RFC8693#section-2.2.2"},
				Status: catalog.Pass, Observed: "400 invalid_request",
				Evidence: &report.Evidence{Request: "grant_type=x&subject_token_type=y", ResponseStatus: 400, Retries: 1},
			},
			{
				ID: "DEL-01", Title: "Actor recorded in act", Level: catalog.Policy,
				Refs:   []string{"RFC8693#section-4.1", "RFC8693#section-1.1"},
				Status: catalog.Skipped, Observed: "capability actor_token=false",
			},
			{
				ID: "ADV-10", Title: "act chain deeper than the limit", Level: catalog.Draft,
				Refs: []string{"RFC8693#section-4.1"}, Draft: "actor-profile",
				Status: catalog.Report, Observed: "no limit up to depth 16",
				Evidence: &report.Evidence{Request: "grant_type=x", ResponseStatus: 200},
			},
		},
		Summary: report.Summary{Pass: 1, Skipped: 1, Report: 1},
	}
}

func TestSummarize(t *testing.T) {
	r := func(level catalog.Level, status catalog.Status) report.Result {
		return report.Result{Level: level, Status: status}
	}
	results := []report.Result{
		r(catalog.Must, catalog.Pass), r(catalog.Must, catalog.Fail), r(catalog.Must, catalog.Fail),
		r(catalog.Should, catalog.Fail), r(catalog.Should, catalog.Pass),
		r(catalog.Policy, catalog.Report), r(catalog.Policy, catalog.Pass), r(catalog.Draft, catalog.Report),
		r(catalog.Policy, catalog.Skipped), r(catalog.Must, catalog.Skipped), r(catalog.Should, catalog.Skipped),
		r(catalog.Must, catalog.Error), r(catalog.Draft, catalog.Error),
	}
	want := report.Summary{MustFail: 2, ShouldFail: 1, Pass: 3, Report: 2, Skipped: 3, Error: 2}
	if got := report.Summarize(results); got != want {
		t.Errorf("Summarize = %+v, want %+v", got, want)
	}
	if got := report.Summarize(nil); got != (report.Summary{}) {
		t.Errorf("Summarize(nil) = %+v, want zero", got)
	}
}

func TestRedact(t *testing.T) {
	full, stripped := jwtParts(`{"sub":"user-1","act":{"sub":"agent-a"}}`)
	short, long := "abcdefgh-pass", "abcdefgh-pass-longer"
	cases := []struct {
		name    string
		in      string
		secrets []string
		want    string
	}{
		{"client secret", "secret " + clientSecret + " and again " + clientSecret + ".", []string{clientSecret},
			"secret " + h12(clientSecret) + " and again " + h12(clientSecret) + "."},
		{"password with spaces", "tried '" + password + "'", []string{"", password}, "tried '" + h12(password) + "'"},
		{"longer secret first", "x " + long + " y " + short + " z", []string{short, long},
			"x " + h12(long) + " y " + h12(short) + " z"},
		{"JWT in prose", "got " + full + " back", nil, "got " + stripped + " back"},
		{"two JWTs", full + " " + full, nil, stripped + " " + stripped},
		{"JWT as form value", "grant_type=x&subject_token=" + full + "&subject_token_type=y", nil,
			"grant_type=x&subject_token=" + stripped + "&subject_token_type=y"},
		{"opaque form values", "grant_type=password&username=user-1&password=hunter2%21&scope=read+write", nil,
			"grant_type=password&username=user-1&password=" + h12("hunter2!") + "&scope=read+write"},
		{"value at the end", "access_token=abc.def", nil, "access_token=" + h12("abc.def")},
		{"value ended by white space", "POST form refresh_token=rt-1 done", nil, "POST form refresh_token=" + h12("rt-1") + " done"},
		{"every sensitive name", "actor_token=a1&token=t1&client_secret=c1&assertion=s1&client_assertion=k1&id_token=i1", nil,
			"actor_token=" + h12("a1") + "&token=" + h12("t1") + "&client_secret=" + h12("c1") + "&assertion=" + h12("s1") +
				"&client_assertion=" + h12("k1") + "&id_token=" + h12("i1")},
		{"whole names only", "subject_token_type=urn%3Ax&token_type=Bearer&issued_token_type=urn%3Ay&token_type_hint=access_token&token=opaque123", nil,
			"subject_token_type=urn%3Ax&token_type=Bearer&issued_token_type=urn%3Ay&token_type_hint=access_token&token=" + h12("opaque123")},
		{"undecodable value hashed as written", "token=%zz", nil, "token=" + h12("%zz")},
		{"empty value left alone", "token=&scope=read", nil, "token=&scope=read"},
		{"true and false are not secrets", "capability actor_token=false", nil, "capability actor_token=false"},
		{"true beside a real value", `actor_token=true&token=tok-5 {"token":"false"}`, nil, `actor_token=true&token=` + h12("tok-5") + ` {"token":"false"}`},
		{"form value inside a JSON string", `{"request":"token=opaque-9"}`, nil, `{"request":"token=` + h12("opaque-9") + `"}`},
		{"form value inside markup", "<td>password=pw-1</td> 'client_secret=cs-2'", nil,
			"<td>password=" + h12("pw-1") + "</td> 'client_secret=" + h12("cs-2") + "'"},
		{"JSON members", `{"access_token":"opaque-at","token_type":"Bearer","refresh_token" : "opaque-rt","expires_in":300}`, nil,
			`{"access_token":"` + h12("opaque-at") + `","token_type":"Bearer","refresh_token" : "` + h12("opaque-rt") + `","expires_in":300}`},
		{"JSON member holding a JWT", `{"access_token":"` + full + `"}`, nil, `{"access_token":"` + stripped + `"}`},
		{"JSON inside a JSON string", `body {\"refresh_token\":\"rt-9\",\"scope\":\"read\"}`, nil,
			`body {\"refresh_token\":\"` + h12("rt-9") + `\",\"scope\":\"read\"}`},
		{"Bearer opaque", "Authorization: Bearer opaque-token-xyz", nil, "Authorization: Bearer " + h12("opaque-token-xyz")},
		{"Bearer JWT", "Authorization: Bearer " + full, nil, "Authorization: Bearer " + stripped},
		{"Basic", "Authorization: Basic YWdlbnQtYTpzZWNyZXQ=", nil, "Authorization: Basic " + h12("YWdlbnQtYTpzZWNyZXQ=")},
		{"already redacted", "client_secret=sha256:0123456789ab&token=" + stripped + " Bearer sha256:ba9876543210", nil,
			"client_secret=sha256:0123456789ab&token=" + stripped + " Bearer sha256:ba9876543210"},
		{"nothing to redact", "400 invalid_request: subject_token is missing", []string{clientSecret}, "400 invalid_request: subject_token is missing"},
		{"empty", "", []string{clientSecret}, ""},
	}
	changed := 0
	for _, c := range cases {
		got := report.Redact(c.in, c.secrets)
		if got != c.want {
			t.Errorf("%s:\n  in   %s\n  got  %s\n  want %s", c.name, c.in, got, c.want)
		}
		if again := report.Redact(got, c.secrets); again != got {
			t.Errorf("%s: not idempotent:\n  once  %s\n  twice %s", c.name, got, again)
		}
		if got != c.in {
			changed++
		}
	}
	if changed < 15 {
		t.Errorf("Redact changed only %d inputs", changed)
	}
}

func TestSanitize(t *testing.T) {
	full, stripped := jwtParts(`{"sub":"user-1"}`)
	doc := validDoc()
	doc.Results[0].Observed = "401 for client secret " + clientSecret
	doc.Results[0].Evidence.Request = "grant_type=x&subject_token=" + full + "&client_secret=" + clientSecret + "&password=opaque-pw"
	before := validDoc()
	before.Results[0].Observed = doc.Results[0].Observed
	before.Results[0].Evidence.Request = doc.Results[0].Evidence.Request

	got := report.Sanitize(doc, []string{clientSecret})
	if got == nil {
		t.Fatal("Sanitize returned nil for a document")
	}
	if want := "401 for client secret " + h12(clientSecret); got.Results[0].Observed != want {
		t.Errorf("observed = %q, want %q", got.Results[0].Observed, want)
	}
	if want := "grant_type=x&subject_token=" + stripped + "&client_secret=" + h12(clientSecret) + "&password=" + h12("opaque-pw"); got.Results[0].Evidence.Request != want {
		t.Errorf("evidence.request = %q, want %q", got.Results[0].Evidence.Request, want)
	}
	if got.Results[0].Evidence.ResponseStatus != 400 || got.Results[0].Evidence.Retries != 1 {
		t.Errorf("evidence numbers changed: %+v", got.Results[0].Evidence)
	}
	if got.Results[1].Evidence != nil {
		t.Errorf("a result without evidence gained one")
	}
	if !reflect.DeepEqual(doc, before) {
		t.Errorf("Sanitize modified its input")
	}
	// everything else is carried over
	before.Results[0].Observed = got.Results[0].Observed
	before.Results[0].Evidence.Request = got.Results[0].Evidence.Request
	if !reflect.DeepEqual(got, before) {
		t.Errorf("Sanitize changed more than observed and evidence.request:\n got %+v\nwant %+v", got, before)
	}
	// a deep copy: writing to the copy leaves the input alone
	got.Results[1].Refs[0] = "changed"
	got.Profiles[0] = "changed"
	got.Capabilities["may_act"] = "changed"
	got.Results[2].Evidence.Request = "changed"
	if doc.Results[1].Refs[0] == "changed" || doc.Profiles[0] == "changed" || doc.Capabilities["may_act"] == "changed" || doc.Results[2].Evidence.Request == "changed" {
		t.Errorf("Sanitize shares memory with its input")
	}
	if report.Sanitize(nil, nil) != nil {
		t.Errorf("Sanitize(nil) is not nil")
	}
}

func TestCheck(t *testing.T) {
	full, stripped := jwtParts(`{"sub":"user-1"}`)
	secrets := []string{clientSecret, "", password}
	clean := []string{
		"",
		"400 invalid_request: subject_token is missing",
		"grant_type=x&subject_token=" + stripped + "&subject_token_type=y&client_secret=" + h12(clientSecret),
		"token=sha256:0a1b2c3d4e5f&amp;token_type_hint=access_token",
		`{"request": "password=sha256:0a1b2c3d4e5f&scope=read", "observed": "{\"access_token\":\"` + stripped + `\"}"}`,
		`{"access_token": "sha256:0a1b2c3d4e5f", "token_type": "Bearer", "token": ""}`,
		`{"request": "token=` + stripped + `"}`,
		"<td>token=sha256:0a1b2c3d4e5f</td><td>subject_token=" + stripped + "</td>",
		"subject_token_type=urn:ietf:params:oauth:token-type:access_token token_type=Bearer",
		`{"observed": "capability actor_token=false"}`,
	}
	for _, c := range clean {
		if err := report.Check([]byte(c), secrets); err != nil {
			t.Errorf("Check(%q) = %v, want nil", c, err)
		}
	}
	dirty := []struct{ data, leak string }{
		{"got " + full + " back", "c2lnbmF0dXJlLWJ5dGVzLW9mLXRoZS10b2tlbg"},
		{"<td>client secret " + clientSecret + "</td>", clientSecret},
		{"tried " + password, password},
		{"grant_type=x&subject_token=opaque-subject-token-1&subject_token_type=y", "opaque-subject-token-1"},
		{"refresh_token=opaque-refresh-2", "opaque-refresh-2"},
		{`{"access_token": "opaque-access-3"}`, "opaque-access-3"},
		{`{"observed": "{\"refresh_token\":\"opaque-refresh-4\"}"}`, "opaque-refresh-4"},
		{"password=hunter2", "hunter2"},
	}
	for _, c := range dirty {
		err := report.Check([]byte(c.data), secrets)
		if !errors.Is(err, report.ErrUnredacted) {
			t.Errorf("Check(%q) = %v, want ErrUnredacted", c.data, err)
			continue
		}
		if strings.Contains(err.Error(), c.leak) {
			t.Errorf("Check's error repeats the secret: %q", err)
		}
	}
	// what Redact produces passes Check
	for _, c := range dirty {
		if err := report.Check([]byte(report.Redact(c.data, secrets)), secrets); err != nil {
			t.Errorf("Check(Redact(%q)) = %v, want nil", c.data, err)
		}
	}
}

func keys(m map[string]json.RawMessage) []string {
	var k []string
	for name := range m {
		k = append(k, name)
	}
	sort.Strings(k)
	return k
}

func TestMarshalFormat(t *testing.T) {
	doc := validDoc()
	doc.Results[0].Observed = "400 <invalid_request> & more"
	data, err := report.Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	text := string(data)
	if !strings.HasPrefix(text, "{\n  \"schema\": \""+report.Schema+"\",\n  \"suite_version\": \"0.1.0\",\n  \"target\": {\n    \"name\": \"keycloak-local\",") {
		t.Errorf("not two-space-indented JSON in the struct's member order:\n%.200s", text)
	}
	if !strings.HasSuffix(text, "}\n") || strings.HasSuffix(text, "\n\n") {
		t.Errorf("does not end with exactly one newline")
	}
	if !strings.Contains(text, `"observed": "400 <invalid_request> & more"`) {
		t.Errorf("<, > and & must be written literally (no \\u0026), so the redaction check can read the text")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	wantTop := []string{"authorised_by", "capabilities", "profiles", "results", "run_at", "schema", "suite_version", "summary", "target"}
	if got := keys(top); !reflect.DeepEqual(got, wantTop) {
		t.Errorf("top-level members %v, want %v", got, wantTop)
	}
	var results []map[string]json.RawMessage
	if err := json.Unmarshal(top["results"], &results); err != nil || len(results) != 3 {
		t.Fatalf("results: %v (%d)", err, len(results))
	}
	plain := []string{"evidence", "id", "level", "observed", "refs", "status", "title"}
	if got := keys(results[0]); !reflect.DeepEqual(got, plain) {
		t.Errorf("result members %v, want %v", got, plain)
	}
	if got := keys(results[2]); !reflect.DeepEqual(got, append([]string{"draft"}, plain...)) {
		t.Errorf("DRAFT result members %v", got)
	}
	if string(results[2]["draft"]) != `"actor-profile"` {
		t.Errorf("draft = %s, want the bare name", results[2]["draft"])
	}
	if string(results[1]["evidence"]) != "null" {
		t.Errorf("absent evidence = %s, want null", results[1]["evidence"])
	}
	var ev map[string]json.RawMessage
	_ = json.Unmarshal(results[0]["evidence"], &ev)
	if got := keys(ev); !reflect.DeepEqual(got, []string{"request", "response_status", "retries"}) {
		t.Errorf("evidence members %v", got)
	}
	var sum map[string]json.RawMessage
	_ = json.Unmarshal(top["summary"], &sum)
	if got := keys(sum); !reflect.DeepEqual(got, []string{"error", "must_fail", "pass", "report", "should_fail", "skipped"}) {
		t.Errorf("summary members %v", got)
	}

	// a run with no test: arrays, never null
	empty := validDoc()
	empty.Profiles, empty.Results, empty.Summary = nil, nil, report.Summary{}
	data, err = report.Marshal(empty)
	if err != nil {
		t.Fatalf("Marshal of a run with no result: %v", err)
	}
	if !strings.Contains(string(data), `"profiles": []`) || !strings.Contains(string(data), `"results": []`) {
		t.Errorf("nil profiles or results are not written as []:\n%s", data)
	}
	if _, err := report.Marshal(nil); !errors.Is(err, report.ErrInvalid) {
		t.Errorf("Marshal(nil) = %v, want ErrInvalid", err)
	}
}

func TestMarshalParseRoundTrip(t *testing.T) {
	doc := validDoc()
	data, err := report.Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	back, err := report.Parse(data)
	if err != nil {
		t.Fatalf("Parse(Marshal(doc)): %v", err)
	}
	if !reflect.DeepEqual(back, doc) {
		t.Errorf("round trip changed the document:\n got %+v\nwant %+v", back, doc)
	}
	again, err := report.Marshal(back)
	if err != nil || !bytes.Equal(again, data) {
		t.Errorf("Marshal is not stable across a round trip (%v)", err)
	}
}

func TestParseTheStoredDocuments(t *testing.T) {
	for dir, name := range map[string]string{"alpha": "alpha-as", "beta": "beta-as"} {
		data, err := os.ReadFile(filepath.Join("../../data/matrix", dir, "results.json"))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := report.Parse(data)
		if err != nil {
			t.Errorf("%s: Parse: %v", dir, err)
			continue
		}
		if doc.Target.Name != name || len(doc.Results) < 8 {
			t.Errorf("%s: target %q with %d results", dir, doc.Target.Name, len(doc.Results))
		}
		if err := report.Check(data, nil); err != nil {
			t.Errorf("%s: Check: %v", dir, err)
		}
	}
}

// invalid lists one broken rule each: the edit, and what the error must name.
var invalid = []struct {
	name  string
	edit  func(d *report.Document)
	names []string
}{
	{"schema", func(d *report.Document) { d.Schema = "https://example.invalid/other" }, []string{"schema"}},
	{"suite_version", func(d *report.Document) { d.SuiteVersion = "" }, []string{"suite_version"}},
	{"target.name", func(d *report.Document) { d.Target.Name = "" }, []string{"target.name"}},
	{"target.kind", func(d *report.Document) { d.Target.Kind = "" }, []string{"target.kind"}},
	{"run_at empty", func(d *report.Document) { d.RunAt = "" }, []string{"run_at"}},
	{"run_at not RFC 3339", func(d *report.Document) { d.RunAt = "2027-05-10 10:00:00" }, []string{"run_at"}},
	{"run_at not UTC", func(d *report.Document) { d.RunAt = "2027-05-10T12:00:00+02:00" }, []string{"run_at"}},
	{"authorised_by", func(d *report.Document) { d.AuthorisedBy = "operator" }, []string{"authorised_by"}},
	{"capabilities", func(d *report.Document) { d.Capabilities = nil }, []string{"capabilities"}},
	{"unknown profile", func(d *report.Document) { d.Profiles = []string{"core", "mcp-rs"} }, []string{"profiles"}},
	{"duplicate profile", func(d *report.Document) { d.Profiles = []string{"core", "core"} }, []string{"profiles"}},
	{"result id", func(d *report.Document) { d.Results[1].ID = "" }, []string{"id"}},
	{"duplicate result id", func(d *report.Document) { d.Results[1].ID = "CORE-02" }, []string{"id", "CORE-02"}},
	{"result title", func(d *report.Document) { d.Results[1].Title = "" }, []string{"title", "DEL-01"}},
	{"result level", func(d *report.Document) { d.Results[1].Level = "MAY" }, []string{"level", "DEL-01"}},
	{"result status", func(d *report.Document) { d.Results[1].Status = "passed" }, []string{"status", "DEL-01"}},
	{"result refs", func(d *report.Document) { d.Results[1].Refs = nil }, []string{"refs", "DEL-01"}},
	{"draft missing", func(d *report.Document) { d.Results[2].Draft = "" }, []string{"draft", "ADV-10"}},
	{"draft on a non-draft", func(d *report.Document) { d.Results[0].Draft = "actor-profile" }, []string{"draft", "CORE-02"}},
	{"summary", func(d *report.Document) { d.Summary.MustFail = 1 }, []string{"summary"}},
	{"summary after a status change", func(d *report.Document) { d.Results[0].Status = catalog.Fail }, []string{"summary"}},
}

func TestMarshalRejectsInvalidDocuments(t *testing.T) {
	if _, err := report.Marshal(validDoc()); err != nil {
		t.Fatalf("Marshal(valid) = %v", err)
	}
	for _, c := range invalid {
		doc := validDoc()
		c.edit(doc)
		data, err := report.Marshal(doc)
		if !errors.Is(err, report.ErrInvalid) {
			t.Errorf("%s: Marshal = %v, want ErrInvalid", c.name, err)
			continue
		}
		if data != nil {
			t.Errorf("%s: Marshal returned data with an error", c.name)
		}
		for _, n := range c.names {
			if !strings.Contains(err.Error(), n) {
				t.Errorf("%s: error %q does not name %q", c.name, err, n)
			}
		}
	}
}

func TestParseRejectsInvalidInput(t *testing.T) {
	good, err := json.MarshalIndent(validDoc(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := report.Parse(good); err != nil {
		t.Fatalf("Parse(valid) = %v", err)
	}
	bad := map[string][]byte{
		"nil":             nil,
		"empty":           {},
		"white space":     []byte(" \n\t"),
		"not JSON":        []byte("results: []"),
		"an array":        []byte("[]"),
		"null":            []byte("null"),
		"truncated":       good[:len(good)/2],
		"two documents":   append(append([]byte{}, good...), good...),
		"trailing text":   append(append([]byte{}, good...), []byte("x")...),
		"oversized":       append(append([]byte{}, good...), bytes.Repeat([]byte(" "), report.MaxFileBytes)...),
		"wrong type":      bytes.Replace(good, []byte(`"response_status": 400`), []byte(`"response_status": "400"`), 1),
		"unknown member":  bytes.Replace(good, []byte(`"run_at"`), []byte(`"extra": 1, "run_at"`), 1),
		"unknown result":  bytes.Replace(good, []byte(`"observed"`), []byte(`"notes": "", "observed"`), 1),
		"unknown in evid": bytes.Replace(good, []byte(`"retries"`), []byte(`"headers": {}, "retries"`), 1),
	}
	for _, member := range []string{"schema", "suite_version", "target", "run_at", "authorised_by", "capabilities", "summary"} {
		var m map[string]json.RawMessage
		_ = json.Unmarshal(good, &m)
		delete(m, member)
		bad["without "+member], _ = json.Marshal(m)
	}
	for name, data := range bad {
		doc, err := report.Parse(data)
		if !errors.Is(err, report.ErrInvalid) {
			t.Errorf("%s: Parse = %v, want ErrInvalid", name, err)
		}
		if doc != nil {
			t.Errorf("%s: Parse returned a document with an error", name)
		}
	}
	// the same rules as Marshal
	for _, c := range invalid {
		doc := validDoc()
		c.edit(doc)
		data, _ := json.Marshal(doc)
		_, err := report.Parse(data)
		if !errors.Is(err, report.ErrInvalid) {
			t.Errorf("%s: Parse = %v, want ErrInvalid", c.name, err)
			continue
		}
		for _, n := range c.names {
			if !strings.Contains(err.Error(), n) {
				t.Errorf("%s: error %q does not name %q", c.name, err, n)
			}
		}
	}
}

func listing(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out", "keycloak-local", "results.json")
	first := []byte("{\"observed\": \"400 invalid_request\"}\n")
	if err := report.WriteFile(path, first, []string{clientSecret}); err != nil {
		t.Fatalf("WriteFile into missing directories: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("file content %q, %v", got, err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o644 {
		t.Errorf("mode %v, want 0644", info.Mode().Perm())
	}
	// replace
	second := []byte("{\"observed\": \"200\"}\n")
	if err := report.WriteFile(path, second, nil); err != nil {
		t.Fatalf("WriteFile over an existing file: %v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, second) {
		t.Errorf("file not replaced: %q", got)
	}
	// empty data is a valid file (the caller decides what to write)
	if err := report.WriteFile(filepath.Join(dir, "out", "empty.md"), nil, nil); err != nil {
		t.Errorf("WriteFile of no data: %v", err)
	}
	// the redaction check runs on every write: nothing is written, the old file stays
	for _, dirty := range []string{"secret " + clientSecret, "access_token=opaque-token-7"} {
		err := report.WriteFile(path, []byte(dirty), []string{clientSecret})
		if !errors.Is(err, report.ErrUnredacted) {
			t.Errorf("WriteFile(%q) = %v, want ErrUnredacted", dirty, err)
		}
		fresh := filepath.Join(dir, "out", "fresh", "report.md")
		if err := report.WriteFile(fresh, []byte(dirty), []string{clientSecret}); !errors.Is(err, report.ErrUnredacted) {
			t.Errorf("WriteFile(new file, %q) = %v, want ErrUnredacted", dirty, err)
		}
		if _, err := os.Stat(fresh); err == nil {
			t.Errorf("a file that failed the redaction check was written")
		}
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, second) {
		t.Errorf("a failed write changed the existing file: %q", got)
	}
	if names := listing(t, filepath.Dir(path)); !reflect.DeepEqual(names, []string{"results.json"}) {
		t.Errorf("directory holds %v, want only results.json", names)
	}
}

func TestWriteFileLeavesNoTemporaryFileOnFailure(t *testing.T) {
	dir := t.TempDir()
	// the destination is a non-empty directory: the rename cannot succeed
	path := filepath.Join(dir, "results.json")
	if err := os.MkdirAll(filepath.Join(path, "keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := report.WriteFile(path, []byte("clean\n"), nil)
	if err == nil {
		t.Errorf("WriteFile over a directory = nil, want an error")
	}
	if errors.Is(err, report.ErrUnredacted) || (err != nil && strings.Contains(err.Error(), "not implemented")) {
		t.Errorf("WriteFile over a directory: wrong error %v", err)
	}
	if names := listing(t, dir); !reflect.DeepEqual(names, []string{"results.json"}) {
		t.Errorf("after a failed write the directory holds %v, want only the old entry", names)
	}
	// a parent that is a file
	file := filepath.Join(dir, "plain")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = report.WriteFile(filepath.Join(file, "results.json"), []byte("clean\n"), nil)
	if err == nil || strings.Contains(err.Error(), "not implemented") {
		t.Errorf("WriteFile below a regular file = %v, want an I/O error", err)
	}
	if got, _ := os.ReadFile(file); string(got) != "x" {
		t.Errorf("the regular file was changed: %q", got)
	}
}

func TestWriteFileConcurrentWritersLeaveOneCompleteVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.json")
	const writers, rounds = 8, 10
	versions := map[string]bool{}
	payload := make([][]byte, writers)
	for i := range payload {
		payload[i] = []byte(fmt.Sprintf("{\"writer\": %d, \"fill\": \"%s\"}\n", i, strings.Repeat(string(rune('a'+i)), 60_000)))
		versions[string(payload[i])] = true
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	readers.Add(1)
	go func() {
		defer readers.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue // not written yet
			}
			if !versions[string(data)] {
				t.Errorf("a reader saw a partial file of %d bytes", len(data))
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				if err := report.WriteFile(path, payload[i], []string{clientSecret}); err != nil {
					t.Errorf("writer %d: %v", i, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(stop)
	readers.Wait()
	data, err := os.ReadFile(path)
	if err != nil || !versions[string(data)] {
		t.Errorf("final file is not one complete version (%d bytes, %v)", len(data), err)
	}
	if names := listing(t, dir); !reflect.DeepEqual(names, []string{"results.json"}) {
		t.Errorf("directory holds %v, want only results.json", names)
	}
}
