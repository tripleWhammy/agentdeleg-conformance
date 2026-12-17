// Package catalog is the test metadata table (spec section 4) and its renderings.
package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Level says how binding the tested behaviour is.
type Level string

// Levels.
const (
	Must   Level = "MUST"
	Should Level = "SHOULD"
	Policy Level = "POLICY"
	Draft  Level = "DRAFT"
)

// Status is the outcome of one test in one run.
type Status string

// Statuses.
const (
	Pass    Status = "pass"
	Fail    Status = "fail"
	Report  Status = "report"
	Skipped Status = "skipped"
	Error   Status = "error"
)

// Profile names, in catalogue order.
const (
	Core        = "core"
	Delegation  = "delegation"
	Adversarial = "adversarial"
	Audit       = "audit"
)

// Entry is one row of the catalogue.
type Entry struct {
	ID            string   `json:"id"`
	Profile       string   `json:"profile"`
	Title         string   `json:"title"`
	Level         Level    `json:"level"`
	Refs          []string `json:"refs"`
	Draft         string   `json:"draft,omitempty"` // "draft:<name>", DRAFT entries only
	Requires      []string `json:"requires"`
	Preconditions []string `json:"preconditions"`
	Steps         []string `json:"steps"`
	Assertions    []string `json:"assertions"`
}

// Profiles returns the four profile names in catalogue order.
func Profiles() []string { return []string{Core, Delegation, Adversarial, Audit} }

// All returns the 30 entries in catalogue order.
func All() []Entry {
	out := make([]Entry, len(table))
	for i, e := range table {
		out[i] = clone(e)
	}
	return out
}

// Lookup returns the entry with the given id.
func Lookup(id string) (Entry, bool) {
	for _, e := range table {
		if e.ID == id {
			return clone(e), true
		}
	}
	return Entry{}, false
}

// ByProfile returns one profile's entries in catalogue order.
func ByProfile(profile string) []Entry {
	var out []Entry
	for _, e := range table {
		if e.Profile == profile {
			out = append(out, clone(e))
		}
	}
	return out
}

// clone copies an entry together with the lists inside it.
func clone(e Entry) Entry {
	e.Refs = slices.Clone(e.Refs)
	e.Requires = slices.Clone(e.Requires)
	e.Preconditions = slices.Clone(e.Preconditions)
	e.Steps = slices.Clone(e.Steps)
	e.Assertions = slices.Clone(e.Assertions)
	return e
}

var (
	idPattern    = regexp.MustCompile(`^(CORE|DEL|ADV|AUD)-[0-9]{2}$`)
	draftPattern = regexp.MustCompile(`^draft:[a-z0-9-]+$`)

	prefixProfiles = map[string]string{"CORE": Core, "DEL": Delegation, "ADV": Adversarial, "AUD": Audit}

	// requirements are the names an entry may list in Requires.
	requirements = []string{
		"actor_token", "resource_param", "may_act", "introspection", "revocation",
		"short_lived_client", "resource_server",
	}
)

// Validate checks entries against the catalogue rules (NFR-4).
func Validate(entries []Entry) error {
	if len(entries) == 0 {
		return errors.New("catalog: no entries")
	}
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if err := validateEntry(e, seen); err != nil {
			return fmt.Errorf("catalog: entry %q: %w", e.ID, err)
		}
		seen[e.ID] = true
	}
	return nil
}

// validateEntry applies the per-entry rules in the contract's order; seen holds the earlier ids.
func validateEntry(e Entry, seen map[string]bool) error {
	if !idPattern.MatchString(e.ID) {
		return errors.New("malformed id")
	}
	if seen[e.ID] {
		return errors.New("duplicate id")
	}
	prefix, _, _ := strings.Cut(e.ID, "-")
	if e.Profile != prefixProfiles[prefix] {
		return fmt.Errorf("profile %q does not match the id prefix", e.Profile)
	}
	if e.Title == "" {
		return errors.New("empty title")
	}
	if err := nonEmpty("refs", e.Refs); err != nil {
		return err
	}
	switch e.Level {
	case Must, Should, Policy, Draft:
	default:
		return fmt.Errorf("unknown level %q", e.Level)
	}
	if e.Level == Draft && !draftPattern.MatchString(e.Draft) {
		return fmt.Errorf("a DRAFT entry needs a draft:<name> label, got %q", e.Draft)
	}
	if e.Level != Draft && e.Draft != "" {
		return fmt.Errorf("a %s entry must not carry the label %q", e.Level, e.Draft)
	}
	for _, r := range e.Requires {
		if !slices.Contains(requirements, r) {
			return fmt.Errorf("unknown requirement %q", r)
		}
	}
	if err := nonEmpty("preconditions", e.Preconditions); err != nil {
		return err
	}
	if err := nonEmpty("steps", e.Steps); err != nil {
		return err
	}
	return nonEmpty("assertions", e.Assertions)
}

// nonEmpty requires at least one item and no empty one.
func nonEmpty(name string, list []string) error {
	if len(list) == 0 {
		return fmt.Errorf("no %s", name)
	}
	if slices.Contains(list, "") {
		return fmt.Errorf("empty item in %s", name)
	}
	return nil
}

// JSON renders entries for `adc catalog --format json`.
func JSON(entries []Entry) ([]byte, error) {
	// A shallow copy, so that normalising Requires leaves the caller's entries alone.
	out := append([]Entry{}, entries...)
	for i := range out {
		if out[i].Requires == nil {
			out[i].Requires = []string{}
		}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return nil, fmt.Errorf("catalog: encode JSON: %w", err)
	}
	return b.Bytes(), nil
}

// Markdown renders entries for `adc catalog --format md` (docs/test-catalog.md).
func Markdown(entries []Entry) []byte {
	var b bytes.Buffer
	b.WriteString("# Test catalogue\n")
	for _, p := range Profiles() {
		headed := false
		for _, e := range entries {
			if e.Profile != p {
				continue
			}
			if !headed {
				fmt.Fprintf(&b, "\n## %s\n\n| Id | Title | Level | Refs | Requires |\n|---|---|---|---|---|\n", p)
				headed = true
			}
			level := string(e.Level)
			if e.Level == Draft {
				level += " (" + e.Draft + ")"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cell(e.ID), cell(e.Title), cell(level),
				cell(strings.Join(e.Refs, ", ")), cell(strings.Join(e.Requires, ", ")))
		}
	}
	return b.Bytes()
}

// cell escapes the column separator inside a table cell.
func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }
