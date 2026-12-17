package report

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
)

func sampleDoc() *Document {
	return &Document{
		Schema:       Schema,
		SuiteVersion: SuiteVersion,
		Target:       TargetInfo{Name: "local", Kind: "authorization_server"},
		RunAt:        "2027-05-10T10:00:00.5Z",
		AuthorisedBy: "flag",
		Capabilities: map[string]any{"nested": map[string]any{"list": []any{"a"}}},
		Results: []Result{{
			ID: "CORE-01", Title: "t", Level: catalog.Must, Refs: []string{"RFC8693"},
			Status: catalog.Fail, Evidence: &Evidence{Request: "x", ResponseStatus: 0},
		}},
		Summary: Summary{MustFail: 1},
	}
}

func TestParseRejectsMembersThatDifferOnlyInCase(t *testing.T) {
	data, err := Marshal(sampleDoc())
	if err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{`"schema"`, `"name"`, `"observed"`, `"retries"`, `"pass"`} {
		edited := bytes.Replace(data, []byte(from), []byte(strings.ToUpper(from)), 1)
		if _, err := Parse(edited); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse with %s upper-cased = %v, want ErrInvalid", from, err)
		}
	}
}

func TestValidateEvidenceRange(t *testing.T) {
	doc := sampleDoc()
	doc.Results[0].Evidence.ResponseStatus = 600
	if _, err := Marshal(doc); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "response_status") {
		t.Errorf("response_status 600: %v", err)
	}
	doc = sampleDoc()
	doc.Results[0].Evidence.Retries = -1
	if _, err := Marshal(doc); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "retries") {
		t.Errorf("retries -1: %v", err)
	}
}

func TestSanitizeCopiesNestedCapabilities(t *testing.T) {
	doc := sampleDoc()
	got := Sanitize(doc, nil)
	got.Capabilities["nested"].(map[string]any)["list"].([]any)[0] = "changed"
	if doc.Capabilities["nested"].(map[string]any)["list"].([]any)[0] != "a" {
		t.Errorf("Sanitize shares nested capability values with its input")
	}
}

func TestRedactCredentialAfterParameter(t *testing.T) {
	in := "Authorization: Bearer x&token=abc"
	once := Redact(in, nil)
	if strings.Contains(once, "abc") || Redact(once, nil) != once {
		t.Errorf("Redact(%q) = %q, twice %q", in, once, Redact(once, nil))
	}
}

func TestCheckErrorNamesTheKindOnly(t *testing.T) {
	err := Check([]byte(`{"client_secret": "very-secret-value"}`), nil)
	if !errors.Is(err, ErrUnredacted) || strings.Contains(err.Error(), "very-secret-value") ||
		!strings.Contains(err.Error(), "client_secret") {
		t.Errorf("Check = %v", err)
	}
}
