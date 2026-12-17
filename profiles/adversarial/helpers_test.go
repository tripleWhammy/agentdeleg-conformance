package adversarial

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/oauth"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

func TestPadScopeGivesTheExactBodySize(t *testing.T) {
	for _, token := range []string{"x", strings.Repeat("t.k-n_", 300)} {
		form, err := padScope(subjectForm(token), safety.MaxBodyBytes)
		if err != nil {
			t.Fatalf("padScope: %v", err)
		}
		// The body Exchange sends is the form plus grant_type.
		sent := url.Values{"grant_type": {oauth.GrantTokenExchange}}
		for k, v := range form {
			sent[k] = v
		}
		if n := len(sent.Encode()); n != safety.MaxBodyBytes {
			t.Errorf("body is %d bytes, want %d", n, safety.MaxBodyBytes)
		}
		if scope := form.Get("scope"); !strings.HasPrefix(scope, "read") || strings.Trim(scope[4:], "a") != "" {
			t.Errorf("scope is not read followed by a characters: %.20q", scope)
		}
	}
}

func TestPadScopeRefusesAFormAlreadyOverTheSize(t *testing.T) {
	if _, err := padScope(subjectForm(strings.Repeat("x", 100)), 50); err == nil {
		t.Fatal("padScope accepted a form already over the size")
	}
}

func TestResponseCode(t *testing.T) {
	cases := []struct {
		name   string
		header string
		body   string
		want   string
	}{
		{"json error", "", `{"error":"insufficient_scope"}`, "insufficient_scope"},
		{"bearer challenge", `Bearer error="invalid_token"`, "unauthorized\n", "invalid_token"},
		{"plain text", "", "the current actor is not allowed\n", ""},
	}
	for _, c := range cases {
		res := &runner.Response{Status: http.StatusForbidden, Header: http.Header{}, Body: []byte(c.body)}
		if c.header != "" {
			res.Header.Set("WWW-Authenticate", c.header)
		}
		if got := responseCode(res); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
