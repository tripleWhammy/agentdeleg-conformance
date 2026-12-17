// Package report holds results.json v1, its redaction and the rendered reports.
//
// schema/results-v1.json describes the same document.
package report

import "github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"

// Schema is the value of the "schema" member (a placeholder host until the operator picks one).
const Schema = "https://agentdeleg-conformance.invalid/schema/results/v1"

// SuiteVersion is the value of the "suite_version" member.
const SuiteVersion = "0.1.0"

// Document is one results.json file.
type Document struct {
	Schema       string         `json:"schema"`
	SuiteVersion string         `json:"suite_version"`
	Target       TargetInfo     `json:"target"`
	RunAt        string         `json:"run_at"`
	AuthorisedBy string         `json:"authorised_by"`
	Capabilities map[string]any `json:"capabilities"`
	Profiles     []string       `json:"profiles"`
	Results      []Result       `json:"results"`
	Summary      Summary        `json:"summary"`
}

// TargetInfo identifies the target of a run.
type TargetInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

// Result is the outcome of one test.
type Result struct {
	ID       string         `json:"id"`
	Title    string         `json:"title"`
	Level    catalog.Level  `json:"level"`
	Refs     []string       `json:"refs"`
	Draft    string         `json:"draft,omitempty"` // bare draft name, DRAFT results only
	Status   catalog.Status `json:"status"`
	Observed string         `json:"observed"`
	Evidence *Evidence      `json:"evidence"`
}

// Evidence is the last request a test sent and what came back.
type Evidence struct {
	Request        string `json:"request"`
	ResponseStatus int    `json:"response_status"`
	Retries        int    `json:"retries"`
}

// Summary counts the results of a run.
type Summary struct {
	MustFail   int `json:"must_fail"`
	ShouldFail int `json:"should_fail"`
	Pass       int `json:"pass"`
	Report     int `json:"report"`
	Skipped    int `json:"skipped"`
	Error      int `json:"error"`
}
