// Black-box tests of internal/catalog and of `adc catalog` (bead B04).
package catalog_test

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/cli"
)

// want is one entry of tests/data/catalog.json: the part of the catalogue the spec step pins.
type want struct {
	ID       string   `json:"id"`
	Profile  string   `json:"profile"`
	Title    string   `json:"title"`
	Level    string   `json:"level"`
	Refs     []string `json:"refs"`
	Draft    string   `json:"draft"`
	Requires []string `json:"requires"`
}

func pinned(t *testing.T) []want {
	t.Helper()
	data, err := os.ReadFile("../../data/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var w []want
	if err := json.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	if len(w) != 30 {
		t.Fatalf("tests/data/catalog.json has %d entries", len(w))
	}
	return w
}

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cli.Main(args, &out, &errb, cli.Deps{})
	return code, out.String(), errb.String()
}

// sample is a small valid catalogue that does not depend on All.
func sample() []catalog.Entry {
	return []catalog.Entry{
		{
			ID: "CORE-01", Profile: catalog.Core, Title: "Valid exchange", Level: catalog.Must,
			Refs: []string{"RFC8693#section-2.2.1"}, Requires: []string{},
			Preconditions: []string{"a user token"}, Steps: []string{"send the exchange"}, Assertions: []string{"200"},
		},
		{
			ID: "DEL-06", Profile: catalog.Delegation, Title: "may_act | refusal", Level: catalog.Policy,
			Refs: []string{"RFC8693#section-4.4"}, Requires: []string{"actor_token", "may_act"},
			Preconditions: []string{"p"}, Steps: []string{"s"}, Assertions: []string{"a"},
		},
		{
			ID: "ADV-10", Profile: catalog.Adversarial, Title: "Deep chain", Level: catalog.Draft,
			Refs: []string{"RFC8693#section-4.1", "draft-mcguinness-oauth-actor-profile"}, Draft: "draft:actor-profile",
			Requires:      []string{"actor_token"},
			Preconditions: []string{"p"}, Steps: []string{"s1", "s2"}, Assertions: []string{"a"},
		},
		{
			ID: "AUD-01", Profile: catalog.Audit, Title: "Introspection", Level: catalog.Should,
			Refs: []string{"RFC7662#section-2.2"}, Requires: []string{"introspection"},
			Preconditions: []string{"p"}, Steps: []string{"s"}, Assertions: []string{"a"},
		},
	}
}

func TestProfiles(t *testing.T) {
	want := []string{"core", "delegation", "adversarial", "audit"}
	if got := catalog.Profiles(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Profiles() = %v, want %v", got, want)
	}
	// a fresh slice each call
	catalog.Profiles()[0] = "changed"
	if got := catalog.Profiles(); !reflect.DeepEqual(got, want) {
		t.Errorf("Profiles() changed after the caller wrote to its result: %v", got)
	}
}

func TestAllMatchesThePinnedCatalogue(t *testing.T) {
	pin := pinned(t)
	all := catalog.All()
	if len(all) != len(pin) {
		t.Fatalf("All() has %d entries, want %d", len(all), len(pin))
	}
	for i, w := range pin {
		e := all[i]
		if e.ID != w.ID {
			t.Fatalf("All()[%d].ID = %q, want %q (catalogue order)", i, e.ID, w.ID)
		}
		if e.Profile != w.Profile || e.Title != w.Title || string(e.Level) != w.Level || e.Draft != w.Draft {
			t.Errorf("%s: got profile %q title %q level %q draft %q; want %q %q %q %q",
				w.ID, e.Profile, e.Title, e.Level, e.Draft, w.Profile, w.Title, w.Level, w.Draft)
		}
		if !reflect.DeepEqual(e.Refs, w.Refs) {
			t.Errorf("%s: refs %v, want %v", w.ID, e.Refs, w.Refs)
		}
		if len(e.Requires) != len(w.Requires) || (len(w.Requires) > 0 && !reflect.DeepEqual(e.Requires, w.Requires)) {
			t.Errorf("%s: requires %v, want %v", w.ID, e.Requires, w.Requires)
		}
		for name, list := range map[string][]string{"preconditions": e.Preconditions, "steps": e.Steps, "assertions": e.Assertions} {
			if len(list) == 0 {
				t.Errorf("%s: no %s", w.ID, name)
			}
			for _, s := range list {
				if strings.TrimSpace(s) == "" {
					t.Errorf("%s: an empty string in %s", w.ID, name)
				}
			}
		}
	}
}

func TestAllReturnsAFreshCopy(t *testing.T) {
	a := catalog.All()
	if len(a) != 30 {
		t.Fatalf("All() has %d entries, want 30", len(a))
	}
	a[0].ID = "changed"
	a[0].Refs[0] = "changed"
	a[1].Steps[0] = "changed"
	b := catalog.All()
	if b[0].ID != "CORE-01" || b[0].Refs[0] == "changed" || b[1].Steps[0] == "changed" {
		t.Errorf("All() shares memory between calls: %+v", b[0])
	}
}

func TestLookup(t *testing.T) {
	for _, w := range pinned(t) {
		e, ok := catalog.Lookup(w.ID)
		if !ok || e.ID != w.ID || e.Title != w.Title {
			t.Errorf("Lookup(%q) = %q, %v", w.ID, e.ID, ok)
		}
	}
	for _, id := range []string{"", "core-01", "CORE-1", "ADV-01", "ADV-04", "CORE-10", "AUD-04", " CORE-01"} {
		if e, ok := catalog.Lookup(id); ok || e.ID != "" {
			t.Errorf("Lookup(%q) found %q", id, e.ID)
		}
	}
}

func TestByProfile(t *testing.T) {
	counts := map[string]int{"core": 9, "delegation": 8, "adversarial": 10, "audit": 3}
	first := map[string]string{"core": "CORE-01", "delegation": "DEL-01", "adversarial": "ADV-05", "audit": "AUD-01"}
	last := map[string]string{"core": "CORE-09", "delegation": "DEL-08", "adversarial": "ADV-14", "audit": "AUD-03"}
	for p, n := range counts {
		got := catalog.ByProfile(p)
		if len(got) != n {
			t.Errorf("ByProfile(%q) has %d entries, want %d", p, len(got), n)
			continue
		}
		if got[0].ID != first[p] || got[n-1].ID != last[p] {
			t.Errorf("ByProfile(%q) runs %s..%s, want %s..%s", p, got[0].ID, got[n-1].ID, first[p], last[p])
		}
		for _, e := range got {
			if e.Profile != p {
				t.Errorf("ByProfile(%q) returned %s of profile %q", p, e.ID, e.Profile)
			}
		}
	}
	for _, p := range []string{"", "Core", "mcp-rs", "all"} {
		if got := catalog.ByProfile(p); len(got) != 0 {
			t.Errorf("ByProfile(%q) returned %d entries", p, len(got))
		}
	}
}

func TestValidate(t *testing.T) {
	if err := catalog.Validate(sample()); err != nil {
		t.Fatalf("Validate(sample) = %v, want nil", err)
	}
	if err := catalog.Validate(catalog.All()); err != nil {
		t.Errorf("Validate(All()) = %v, want nil", err)
	}
	if err := catalog.Validate(nil); err == nil {
		t.Errorf("Validate(nil) = nil, want an error")
	}
	cases := []struct {
		name string
		id   string // the id the error must name
		edit func(e []catalog.Entry)
	}{
		{"id shape", "CORE-1", func(e []catalog.Entry) { e[0].ID = "CORE-1" }},
		{"id prefix", "MCP-01", func(e []catalog.Entry) { e[0].ID = "MCP-01" }},
		{"duplicate id", "CORE-01", func(e []catalog.Entry) { e[1] = e[0] }},
		{"profile for prefix", "CORE-01", func(e []catalog.Entry) { e[0].Profile = catalog.Audit }},
		{"unknown profile", "DEL-06", func(e []catalog.Entry) { e[1].Profile = "mcp-rs" }},
		{"empty title", "CORE-01", func(e []catalog.Entry) { e[0].Title = "" }},
		{"no refs", "CORE-01", func(e []catalog.Entry) { e[0].Refs = nil }},
		{"empty ref", "ADV-10", func(e []catalog.Entry) { e[2].Refs = []string{"RFC8693#section-4.1", ""} }},
		{"unknown level", "CORE-01", func(e []catalog.Entry) { e[0].Level = "MAY" }},
		{"empty level", "CORE-01", func(e []catalog.Entry) { e[0].Level = "" }},
		{"draft without label", "ADV-10", func(e []catalog.Entry) { e[2].Draft = "" }},
		{"draft label shape", "ADV-10", func(e []catalog.Entry) { e[2].Draft = "actor-profile" }},
		{"draft label upper case", "ADV-10", func(e []catalog.Entry) { e[2].Draft = "draft:Actor_Profile" }},
		{"label on a non-draft", "CORE-01", func(e []catalog.Entry) { e[0].Draft = "draft:actor-profile" }},
		{"unknown requirement", "DEL-06", func(e []catalog.Entry) { e[1].Requires = []string{"actor_token", "dpop"} }},
		{"no preconditions", "AUD-01", func(e []catalog.Entry) { e[3].Preconditions = nil }},
		{"no steps", "AUD-01", func(e []catalog.Entry) { e[3].Steps = []string{} }},
		{"empty step", "ADV-10", func(e []catalog.Entry) { e[2].Steps = []string{"s1", ""} }},
		{"no assertions", "AUD-01", func(e []catalog.Entry) { e[3].Assertions = nil }},
	}
	for _, c := range cases {
		entries := sample()
		c.edit(entries)
		err := catalog.Validate(entries)
		if err == nil {
			t.Errorf("%s: Validate = nil, want an error", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.id) {
			t.Errorf("%s: error %q does not name the entry %s", c.name, err, c.id)
		}
	}
	// the first failure wins: entry 0 before entry 3
	entries := sample()
	entries[3].Title = ""
	entries[0].Refs = nil
	if err := catalog.Validate(entries); err == nil || !strings.Contains(err.Error(), "CORE-01") || strings.Contains(err.Error(), "AUD-01") {
		t.Errorf("first failure wins: got %v, want an error naming only CORE-01", err)
	}
	// every requirement name of shared.md section 5 is accepted
	entries = sample()
	entries[1].Requires = []string{"actor_token", "resource_param", "may_act", "introspection", "revocation", "short_lived_client", "resource_server"}
	if err := catalog.Validate(entries); err != nil {
		t.Errorf("the seven requirement names: %v", err)
	}
}

func TestJSON(t *testing.T) {
	entries := sample()
	entries[0].Requires = nil // still rendered as []
	data, err := catalog.JSON(entries)
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	text := string(data)
	if !strings.HasPrefix(text, "[\n  {\n    \"id\": \"CORE-01\",\n    \"profile\": \"core\",") {
		t.Errorf("JSON is not a two-space-indented array starting with id and profile:\n%.120s", text)
	}
	if !strings.HasSuffix(text, "]\n") || strings.HasSuffix(text, "\n\n") {
		t.Errorf("JSON does not end with exactly one newline")
	}
	var got []map[string]json.RawMessage
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("JSON output does not parse: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("JSON has %d entries, want 4", len(got))
	}
	for i, m := range got {
		for _, k := range []string{"id", "profile", "title", "level", "refs", "requires", "preconditions", "steps", "assertions"} {
			if _, ok := m[k]; !ok {
				t.Errorf("entry %d lacks %q", i, k)
			}
		}
		if string(m["requires"]) == "null" {
			t.Errorf("entry %d: requires is null, want an array", i)
		}
		_, hasDraft := m["draft"]
		if wantDraft := i == 2; hasDraft != wantDraft {
			t.Errorf("entry %d: draft present = %v, want %v", i, hasDraft, wantDraft)
		}
	}
	if string(got[2]["draft"]) != `"draft:actor-profile"` {
		t.Errorf("draft = %s", got[2]["draft"])
	}
	// round trip through the struct tags
	var back []catalog.Entry
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	entries[0].Requires = []string{}
	if !reflect.DeepEqual(back, entries) {
		t.Errorf("JSON does not round-trip:\n got %+v\nwant %+v", back, entries)
	}
	// deterministic
	again, _ := catalog.JSON(sample())
	first, _ := catalog.JSON(sample())
	if !bytes.Equal(again, first) || len(first) == 0 {
		t.Errorf("JSON is not deterministic")
	}
	// no entries is an empty array, not null
	empty, err := catalog.JSON(nil)
	if err != nil || string(empty) != "[]\n" {
		t.Errorf("JSON(nil) = %q, %v; want \"[]\\n\"", empty, err)
	}
}

func TestMarkdown(t *testing.T) {
	text := string(catalog.Markdown(sample()))
	lines := strings.Split(text, "\n")
	if lines[0] != "# Test catalogue" {
		t.Fatalf("Markdown starts %q, want \"# Test catalogue\"", lines[0])
	}
	if !strings.HasSuffix(text, "\n") || strings.HasSuffix(text, "\n\n") {
		t.Errorf("Markdown does not end with exactly one newline")
	}
	pos := func(line string) int {
		for i, l := range lines {
			if l == line {
				return i
			}
		}
		t.Errorf("Markdown has no line %q:\n%s", line, text)
		return -1
	}
	core, del, adv, aud := pos("## core"), pos("## delegation"), pos("## adversarial"), pos("## audit")
	if !(core < del && del < adv && adv < aud) {
		t.Errorf("profile sections out of order: %d %d %d %d", core, del, adv, aud)
	}
	if n := strings.Count(text, "| Id | Title | Level | Refs | Requires |\n"); n != 4 {
		t.Errorf("%d table headers, want one per profile (4)", n)
	}
	rows := map[string]string{}
	for _, l := range lines {
		if m := regexp.MustCompile(`^\| ([A-Z]+-[0-9]{2}) \|`).FindStringSubmatch(l); m != nil {
			rows[m[1]] = l
		}
	}
	if len(rows) != 4 {
		t.Fatalf("%d entry rows, want 4:\n%s", len(rows), text)
	}
	if !(pos(rows["CORE-01"]) > core && pos(rows["CORE-01"]) < del && pos(rows["AUD-01"]) > aud) {
		t.Errorf("rows are not under their profile heading")
	}
	for id, wants := range map[string][]string{
		"CORE-01": {"Valid exchange", "MUST", "RFC8693#section-2.2.1"},
		"DEL-06":  {`may_act \| refusal`, "POLICY", "actor_token", "may_act"},
		"ADV-10":  {"DRAFT", "draft:actor-profile", "RFC8693#section-4.1", "draft-mcguinness-oauth-actor-profile"},
		"AUD-01":  {"SHOULD", "introspection"},
	} {
		for _, w := range wants {
			if !strings.Contains(rows[id], w) {
				t.Errorf("row %s lacks %q: %s", id, w, rows[id])
			}
		}
	}
	// an escaped pipe does not add a column
	cells := func(row string) int { return strings.Count(strings.ReplaceAll(row, `\|`, ""), "|") }
	if cells(rows["DEL-06"]) != 6 || cells(rows["CORE-01"]) != 6 {
		t.Errorf("rows do not have five cells: %q", rows["DEL-06"])
	}
	// a profile with no entry has no section
	only := string(catalog.Markdown(sample()[:1]))
	if !strings.Contains(only, "## core\n") || strings.Contains(only, "## audit") {
		t.Errorf("Markdown of one core entry has the wrong sections:\n%s", only)
	}
	if !bytes.Equal(catalog.Markdown(sample()), catalog.Markdown(sample())) {
		t.Errorf("Markdown is not deterministic")
	}
}

func TestCatalogCommand(t *testing.T) {
	wantMD := string(catalog.Markdown(catalog.All()))
	wantJSON, _ := catalog.JSON(catalog.All())
	if !strings.HasPrefix(wantMD, "# Test catalogue\n") || len(wantJSON) < 1000 {
		t.Fatalf("the renderings of All() are not there yet")
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"catalog"}, wantMD},
		{[]string{"catalog", "--format", "md"}, wantMD},
		{[]string{"catalog", "--format=md"}, wantMD},
		{[]string{"catalog", "--format", "json"}, string(wantJSON)},
		{[]string{"catalog", "--format=json"}, string(wantJSON)},
	} {
		code, stdout, stderr := runCLI(c.args...)
		if code != 0 || stderr != "" {
			t.Errorf("adc %v: exit %d, stderr %q", c.args, code, stderr)
		}
		if stdout != c.want {
			t.Errorf("adc %v: stdout differs from the rendering of All() (%d bytes, want %d)", c.args, len(stdout), len(c.want))
		}
	}
	for _, args := range [][]string{
		{"catalog", "--format", "html"},
		{"catalog", "--format", ""},
		{"catalog", "--format"},
		{"catalog", "--verbose"},
		{"catalog", "extra"},
		{"catalog", "--format", "json", "extra"},
	} {
		code, stdout, stderr := runCLI(args...)
		if code != 2 || stdout != "" || !strings.HasPrefix(stderr, "adc catalog: ") {
			t.Errorf("adc %v: exit %d, stdout %d bytes, stderr %q; want 2, nothing, a message starting \"adc catalog: \"",
				args, code, len(stdout), stderr)
		}
		if strings.Contains(stderr, "not implemented") {
			t.Errorf("adc %v is still the stub", args)
		}
	}
}

// ADC-AC-11: any test in the catalogue, through `adc catalog --format json`, has an id, a title,
// at least one clause reference, a level and (for DRAFT) a draft:<name> label.
func TestO8AC11_CatalogJSONDescribesEveryTest(t *testing.T) {
	code, stdout, stderr := runCLI("catalog", "--format", "json")
	if code != 0 {
		t.Fatalf("adc catalog --format json: exit %d, stderr %q", code, stderr)
	}
	var got []struct {
		ID    string   `json:"id"`
		Title string   `json:"title"`
		Level string   `json:"level"`
		Refs  []string `json:"refs"`
		Draft *string  `json:"draft"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not a JSON array of entries: %v", err)
	}
	pin := pinned(t)
	if len(got) != len(pin) {
		t.Fatalf("%d entries, want %d", len(got), len(pin))
	}
	label := regexp.MustCompile(`^draft:[a-z0-9-]+$`)
	levels := map[string]int{}
	seen := map[string]bool{}
	for i, e := range got {
		if e.ID != pin[i].ID || e.Level != pin[i].Level {
			t.Errorf("entry %d is %s %s, want %s %s", i, e.ID, e.Level, pin[i].ID, pin[i].Level)
		}
		if seen[e.ID] {
			t.Errorf("%s appears twice", e.ID)
		}
		seen[e.ID] = true
		if strings.TrimSpace(e.Title) == "" {
			t.Errorf("%s has no title", e.ID)
		}
		if len(e.Refs) == 0 {
			t.Errorf("%s has no clause reference", e.ID)
		}
		for _, r := range e.Refs {
			if strings.TrimSpace(r) == "" {
				t.Errorf("%s has an empty clause reference", e.ID)
			}
		}
		levels[e.Level]++
		switch {
		case e.Level == "DRAFT" && (e.Draft == nil || !label.MatchString(*e.Draft)):
			t.Errorf("%s is DRAFT without a draft:<name> label", e.ID)
		case e.Level != "DRAFT" && e.Draft != nil:
			t.Errorf("%s is %s but carries the label %q", e.ID, e.Level, *e.Draft)
		}
	}
	want := map[string]int{"MUST": 11, "SHOULD": 3, "POLICY": 15, "DRAFT": 1}
	if !reflect.DeepEqual(levels, want) {
		t.Errorf("levels %v, want %v", levels, want)
	}
}
