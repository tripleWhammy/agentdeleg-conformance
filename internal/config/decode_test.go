package config

import (
	"strings"
	"testing"
)

func TestParseErrorsNeverQuoteTheFile(t *testing.T) {
	const secret = "Zq81hidden"
	for _, doc := range []string{
		"users:\n  user_1:\n    password: *" + secret + "\n",
		"clients:\n  agent_a: " + secret + "\n",
		"capabilities:\n  may_act: " + secret + "\n",
		"users:\n  user_1:\n    password: " + secret + "\n    password: " + secret + "\n",
	} {
		_, err := Parse([]byte(doc))
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%q: error = %v", doc, err)
		}
	}
}

func TestParseStrictTypes(t *testing.T) {
	for _, doc := range []string{
		"capabilities:\n  may_act: \"yes\"\n",
		"capabilities:\n  max_act_depth: 1.5\n",
		"authorized_targets: [~]\n",
	} {
		_, err := Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "must be") {
			t.Errorf("%q: error = %v", doc, err)
		}
	}
}
