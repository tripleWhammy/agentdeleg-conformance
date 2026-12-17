package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// sensitiveNames is the alternation of parameter names whose values are always redacted.
const sensitiveNames = `access_token|refresh_token|subject_token|actor_token|id_token|token|client_secret|password|assertion|client_assertion`

var (
	// jwtRe matches a compact JWS whose third part (the signature) is not empty.
	jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+`)

	// unsignedJWTRe matches a whole value that is a JWT without its signature.
	unsignedJWTRe = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.$`)

	// formRe matches name=value. The name is at the start or after a character that is not a
	// letter, digit or underscore; group 1 is the name and group 2 the value.
	formRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(` + sensitiveNames + `)=([^&\s"'<>\\]*)`)

	// jsonRe matches "name": "value", each quote optionally escaped once (JSON in a JSON string).
	// Group 1 is the name and group 2 the value, the shortest run up to the closing quote.
	jsonRe = regexp.MustCompile(`\\?"(` + sensitiveNames + `)\\?"\s*:\s*\\?"([^"]*?)\\?"`)

	// credRe matches an Authorization credential; group 1 is the credential.
	credRe = regexp.MustCompile(`(?:Bearer|Basic) ([A-Za-z0-9._~+/=:-]+)`)
)

// hashValue is the redacted form of v: sha256: and the first 12 hex characters of its SHA-256.
func hashValue(v string) string {
	sum := sha256.Sum256([]byte(v))
	return "sha256:" + hex.EncodeToString(sum[:])[:12]
}

// safe reports whether v may appear in output as it is.
func safe(v string) bool {
	return v == "" || v == "true" || v == "false" ||
		strings.HasPrefix(v, "sha256:") || unsignedJWTRe.MatchString(v)
}

// replaceGroup rewrites the given submatch group of every match of re in s with repl(value).
// Everything outside the group stays byte for byte.
func replaceGroup(s string, re *regexp.Regexp, group int, repl func(string) string) string {
	matches := re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, m := range matches {
		start, end := m[2*group], m[2*group+1]
		if start < 0 {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(repl(s[start:end]))
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

// secretReplacer replaces every non-empty secret with its hash, longer secrets first.
func secretReplacer(secrets []string) *strings.Replacer {
	seen := map[string]bool{}
	var list []string
	for _, s := range secrets {
		if s != "" && !seen[s] {
			seen[s] = true
			list = append(list, s)
		}
	}
	if len(list) == 0 {
		return nil
	}
	sort.SliceStable(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	pairs := make([]string, 0, 2*len(list))
	for _, s := range list {
		pairs = append(pairs, s, hashValue(s))
	}
	return strings.NewReplacer(pairs...)
}

// redact implements Redact.
func redact(s string, secrets []string) string {
	if s == "" {
		return s
	}
	// 1. Known secrets.
	if r := secretReplacer(secrets); r != nil {
		s = r.Replace(s)
	}
	// 2. JWT signatures.
	s = jwtRe.ReplaceAllStringFunc(s, func(tok string) string {
		return tok[:strings.LastIndexByte(tok, '.')+1]
	})
	// 3. Sensitive parameters, form then JSON.
	s = replaceGroup(s, formRe, 2, func(v string) string {
		if safe(v) {
			return v
		}
		if dec, err := url.QueryUnescape(v); err == nil {
			return hashValue(dec)
		}
		return hashValue(v)
	})
	s = replaceGroup(s, jsonRe, 2, func(v string) string {
		if safe(v) {
			return v
		}
		return hashValue(v)
	})
	// 4. Credentials.
	return replaceGroup(s, credRe, 1, func(v string) string {
		if safe(v) {
			return v
		}
		return hashValue(v)
	})
}

// check implements Check.
func check(data []byte, secrets []string) error {
	if len(data) == 0 {
		return nil
	}
	s := string(data)
	for _, secret := range secrets {
		if secret != "" && strings.Contains(s, secret) {
			return fmt.Errorf("%w: a known secret appears in the text", ErrUnredacted)
		}
	}
	if jwtRe.MatchString(s) {
		return fmt.Errorf("%w: a JWT with a signature appears in the text", ErrUnredacted)
	}
	if name, ok := unsafeParam(s, formRe); ok {
		return fmt.Errorf("%w: form parameter %s has an unredacted value", ErrUnredacted, name)
	}
	if name, ok := unsafeParam(s, jsonRe); ok {
		return fmt.Errorf("%w: JSON member %s has an unredacted value", ErrUnredacted, name)
	}
	return nil
}

// unsafeParam returns the name of the first match of re whose value (group 2) is not safe.
func unsafeParam(s string, re *regexp.Regexp) (string, bool) {
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		if !safe(s[m[4]:m[5]]) {
			return s[m[2]:m[3]], true
		}
	}
	return "", false
}
