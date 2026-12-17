package core

import (
	"strings"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/oauth"
)

func TestOnlyAudience(t *testing.T) {
	const want = "https://rs.example/a"
	for name, c := range map[string]struct {
		aud  any
		want bool
	}{
		"string":        {want, true},
		"array of one":  {[]any{want}, true},
		"other string":  {"https://rs.example/b", false},
		"extra entry":   {[]any{want, "https://rs.example/b"}, false},
		"empty array":   {[]any{}, false},
		"missing":       {nil, false},
		"nested array":  {[]any{[]any{want}}, false},
		"not a string":  {[]any{1.0}, false},
		"repeated want": {[]any{want, want}, false},
	} {
		if got := onlyAudience(c.aud, want); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestOutcomeRepeatsOnlyErrorCodes(t *testing.T) {
	for code, want := range map[string]string{
		"":                       "400",
		"invalid_request":        "400 invalid_request",
		"eyJh.eyJi.c2ln":         "400 unrecognised error code",
		strings.Repeat("a", 200): "400 unrecognised error code",
	} {
		if got := outcome(&oauth.TokenResponse{Status: 400, Error: code}); got != want {
			t.Errorf("outcome(%q) = %q, want %q", code, got, want)
		}
	}
}
