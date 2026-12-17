package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
)

// invalid returns an error wrapping ErrInvalid.
func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

var (
	authorisedBy = map[string]bool{"loopback": true, "private": true, "authorized_targets": true, "flag": true}
	profileNames = map[string]bool{catalog.Core: true, catalog.Delegation: true, catalog.Adversarial: true, catalog.Audit: true}
	levels       = map[catalog.Level]bool{catalog.Must: true, catalog.Should: true, catalog.Policy: true, catalog.Draft: true}
	statuses     = map[catalog.Status]bool{catalog.Pass: true, catalog.Fail: true, catalog.Report: true, catalog.Skipped: true, catalog.Error: true}
)

// validate applies the rules shared by Marshal and Parse; the first failure wins.
func validate(doc *Document) error {
	if doc == nil {
		return invalid("no document")
	}
	if doc.Schema != Schema {
		return invalid("schema is %q, want %q", doc.Schema, Schema)
	}
	if doc.SuiteVersion == "" {
		return invalid("suite_version is empty")
	}
	if doc.Target.Name == "" {
		return invalid("target.name is empty")
	}
	if doc.Target.Kind == "" {
		return invalid("target.kind is empty")
	}
	if _, err := time.Parse(time.RFC3339, doc.RunAt); err != nil || !strings.HasSuffix(doc.RunAt, "Z") {
		return invalid("run_at %q is not an RFC 3339 time in UTC ending in Z", doc.RunAt)
	}
	if !authorisedBy[doc.AuthorisedBy] {
		return invalid("authorised_by %q is not loopback, private, authorized_targets or flag", doc.AuthorisedBy)
	}
	if doc.Capabilities == nil {
		return invalid("capabilities is not an object")
	}
	seenProfile := map[string]bool{}
	for _, p := range doc.Profiles {
		if !profileNames[p] {
			return invalid("profiles: %q is not a profile name", p)
		}
		if seenProfile[p] {
			return invalid("profiles: %q appears twice", p)
		}
		seenProfile[p] = true
	}
	seenID := map[string]bool{}
	for i, r := range doc.Results {
		if r.ID == "" {
			return invalid("results[%d]: id is empty", i)
		}
		if seenID[r.ID] {
			return invalid("results[%d]: id %q is used by an earlier result", i, r.ID)
		}
		seenID[r.ID] = true
		if err := validateResult(i, &r); err != nil {
			return err
		}
	}
	if want := Summarize(doc.Results); doc.Summary != want {
		return invalid("summary %+v does not match the results, want %+v", doc.Summary, want)
	}
	return nil
}

// validateResult checks one result whose id is set and unique.
func validateResult(i int, r *Result) error {
	where := fmt.Sprintf("results[%d] (id %q)", i, r.ID)
	if r.Title == "" {
		return invalid("%s: title is empty", where)
	}
	if !levels[r.Level] {
		return invalid("%s: level %q is not MUST, SHOULD, POLICY or DRAFT", where, r.Level)
	}
	if !statuses[r.Status] {
		return invalid("%s: status %q is not pass, fail, report, skipped or error", where, r.Status)
	}
	if len(r.Refs) == 0 {
		return invalid("%s: refs is empty", where)
	}
	for j, ref := range r.Refs {
		if ref == "" {
			return invalid("%s: refs[%d] is empty", where, j)
		}
	}
	if isDraft := r.Level == catalog.Draft; isDraft != (r.Draft != "") {
		if isDraft {
			return invalid("%s: draft is missing on a DRAFT result", where)
		}
		return invalid("%s: draft is set on a %s result", where, r.Level)
	}
	if e := r.Evidence; e != nil {
		if e.ResponseStatus < 0 || e.ResponseStatus > 599 {
			return invalid("%s: evidence.response_status %d is outside 0 to 599", where, e.ResponseStatus)
		}
		if e.Retries < 0 {
			return invalid("%s: evidence.retries is negative", where)
		}
	}
	return nil
}

// Member names of each object of the document, matched case-sensitively.
var (
	documentMembers = memberSet("schema", "suite_version", "target", "run_at", "authorised_by", "capabilities", "profiles", "results", "summary")
	targetMembers   = memberSet("name", "version", "kind")
	resultMembers   = memberSet("id", "title", "level", "refs", "draft", "status", "observed", "evidence")
	evidenceMembers = memberSet("request", "response_status", "retries")
	summaryMembers  = memberSet("must_fail", "should_fail", "pass", "report", "skipped", "error")
)

func memberSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// unknownMember returns the path of the first member of obj that allowed does not list.
func unknownMember(path string, obj map[string]any, allowed map[string]bool) string {
	names := make([]string, 0, len(obj))
	for n := range obj {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !allowed[n] {
			if path == "" {
				return n
			}
			return path + "." + n
		}
	}
	return ""
}

// checkMembers rejects members the structs do not have, at any depth. encoding/json matches
// member names case-insensitively, so DisallowUnknownFields alone would accept "Schema".
func checkMembers(top map[string]any) error {
	if n := unknownMember("", top, documentMembers); n != "" {
		return invalid("unknown member %s", n)
	}
	if t, ok := top["target"].(map[string]any); ok {
		if n := unknownMember("target", t, targetMembers); n != "" {
			return invalid("unknown member %s", n)
		}
	}
	if s, ok := top["summary"].(map[string]any); ok {
		if n := unknownMember("summary", s, summaryMembers); n != "" {
			return invalid("unknown member %s", n)
		}
	}
	results, _ := top["results"].([]any)
	for i, item := range results {
		r, ok := item.(map[string]any)
		if !ok {
			continue // a type error the struct decoder reports
		}
		path := fmt.Sprintf("results[%d]", i)
		if n := unknownMember(path, r, resultMembers); n != "" {
			return invalid("unknown member %s", n)
		}
		if e, ok := r["evidence"].(map[string]any); ok {
			if n := unknownMember(path+".evidence", e, evidenceMembers); n != "" {
				return invalid("unknown member %s", n)
			}
		}
	}
	return nil
}

// parse implements Parse.
func parse(data []byte) (*Document, error) {
	if len(data) > MaxFileBytes {
		return nil, invalid("larger than %d bytes", MaxFileBytes)
	}
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 {
		return nil, invalid("empty input")
	}
	if trimmed[0] != '{' {
		return nil, invalid("not a JSON object")
	}

	// First pass: exactly one JSON object, and no member the structs do not have.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var top map[string]any
	if err := dec.Decode(&top); err != nil {
		return nil, invalid("%v", err)
	}
	if top == nil {
		return nil, invalid("not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid("text after the JSON object")
	}
	if err := checkMembers(top); err != nil {
		return nil, err
	}

	// Second pass: types.
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc Document
	if err := dec.Decode(&doc); err != nil {
		return nil, invalid("%v", err)
	}
	if err := validate(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// marshal implements Marshal.
func marshal(doc *Document) ([]byte, error) {
	if err := validate(doc); err != nil {
		return nil, err
	}
	out := *doc
	if out.Profiles == nil {
		out.Profiles = []string{}
	}
	out.Results = make([]Result, len(doc.Results))
	copy(out.Results, doc.Results)
	for i := range out.Results {
		if out.Results[i].Refs == nil {
			out.Results[i].Refs = []string{}
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&out); err != nil {
		return nil, invalid("%v", err)
	}
	return buf.Bytes(), nil
}
