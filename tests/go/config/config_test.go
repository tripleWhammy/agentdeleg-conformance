// Black-box tests of internal/config (bead B02).
package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
)

// The example profile, with revocation_endpoint added.
const valid = `name: keycloak-local
version: "26.7"
kind: authorization_server
authorization_server:
  issuer: http://localhost:8080/realms/adc
  token_endpoint: http://localhost:8080/realms/adc/protocol/openid-connect/token
  introspection_endpoint: http://localhost:8080/realms/adc/protocol/openid-connect/token/introspect
  revocation_endpoint: http://localhost:8080/realms/adc/protocol/openid-connect/revoke
  jwks_uri: http://localhost:8080/realms/adc/protocol/openid-connect/certs
clients:                 # secrets are env var names, never values
  agent_a: {id: agent-a, secret_env: ADC_AGENT_A_SECRET}
  agent_b: {id: agent-b, secret_env: ADC_AGENT_B_SECRET}
users:
  user_1: {username: user-1, password_env: ADC_USER_1_PASSWORD}
resource_servers:
  rs_a: {url: http://localhost:9001, audience: http://localhost:9001}
  rs_b: {url: http://localhost:9002, audience: http://localhost:9002}
capabilities:
  actor_token: false     # Keycloak 26.7 V2: not accepted
  resource_param: false  # "Not supported yet"
  may_act: true          # experimental delegation feature
  introspection: true
  revocation: true
  max_act_depth: null
authorized_targets: []   # extra hostnames the operator is authorised to test
`

const revocationLine = "  revocation_endpoint: http://localhost:8080/realms/adc/protocol/openid-connect/revoke\n"

// minimal has only what is required, plus the optional short_lived client.
const minimal = `name: tiny
kind: authorization_server
authorization_server:
  issuer: https://as.internal/
  token_endpoint: https://as.internal/token
clients:
  agent_a: {id: a, secret_env: A_SECRET}
  agent_b: {id: b, secret_env: B_SECRET}
  short_lived: {id: s, secret_env: S_SECRET}
users:
  user_1: {username: u, password_env: U_PASSWORD}
resource_servers:
  rs_a: {audience: urn:rs:a}
  rs_b: {audience: urn:rs:b}
`

func mustParse(t *testing.T, doc string) *config.Target {
	t.Helper()
	tg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse of a valid file: %v", err)
	}
	if tg == nil {
		t.Fatal("Parse of a valid file returned nil and no error")
	}
	return tg
}

// replace swaps old for new exactly once; a test whose fixture text drifted fails loudly.
func replace(t *testing.T, doc, old, new string) string {
	t.Helper()
	if strings.Count(doc, old) != 1 {
		t.Fatalf("test bug: %q occurs %d times in the fixture", old, strings.Count(doc, old))
	}
	return strings.Replace(doc, old, new, 1)
}

// fieldError parses doc and returns the *config.Error it must fail with.
func fieldError(t *testing.T, doc string) *config.Error {
	t.Helper()
	tg, err := config.Parse([]byte(doc))
	if err == nil {
		t.Fatalf("Parse accepted an invalid file: %+v", tg)
	}
	var ce *config.Error
	if !errors.As(err, &ce) {
		t.Fatalf("error is not a *config.Error: %v", err)
	}
	return ce
}

func TestParseSpecExample(t *testing.T) {
	tg := mustParse(t, valid)
	if tg.Name != "keycloak-local" || tg.Version != "26.7" || tg.Kind != config.KindAuthorizationServer {
		t.Errorf("name, version, kind = %q, %q, %q", tg.Name, tg.Version, tg.Kind)
	}
	as := tg.AuthorizationServer
	if as.Issuer != "http://localhost:8080/realms/adc" ||
		as.TokenEndpoint != "http://localhost:8080/realms/adc/protocol/openid-connect/token" ||
		as.IntrospectionEndpoint != "http://localhost:8080/realms/adc/protocol/openid-connect/token/introspect" ||
		as.RevocationEndpoint != "http://localhost:8080/realms/adc/protocol/openid-connect/revoke" ||
		as.JWKSURI != "http://localhost:8080/realms/adc/protocol/openid-connect/certs" {
		t.Errorf("authorization_server = %+v", as)
	}
	if got := tg.Clients["agent_a"]; got != (config.Client{ID: "agent-a", SecretEnv: "ADC_AGENT_A_SECRET"}) {
		t.Errorf("clients.agent_a = %+v", got)
	}
	if got := tg.Clients["agent_b"]; got != (config.Client{ID: "agent-b", SecretEnv: "ADC_AGENT_B_SECRET"}) {
		t.Errorf("clients.agent_b = %+v", got)
	}
	if len(tg.Clients) != 2 {
		t.Errorf("clients = %v", tg.Clients)
	}
	if got := tg.Users["user_1"]; got != (config.User{Username: "user-1", PasswordEnv: "ADC_USER_1_PASSWORD"}) {
		t.Errorf("users.user_1 = %+v", got)
	}
	if got := tg.ResourceServers["rs_b"]; got != (config.ResourceServer{URL: "http://localhost:9002", Audience: "http://localhost:9002"}) {
		t.Errorf("resource_servers.rs_b = %+v", got)
	}
	c := tg.Capabilities
	if c.ActorToken || c.ResourceParam || !c.MayAct || !c.Introspection || !c.Revocation || c.MaxActDepth != nil {
		t.Errorf("capabilities = %+v", c)
	}
	if len(tg.AuthorizedTargets) != 0 {
		t.Errorf("authorized_targets = %v", tg.AuthorizedTargets)
	}
}

func TestParseSpecExampleWithoutRevocationEndpoint(t *testing.T) {
	ce := fieldError(t, replace(t, valid, revocationLine, ""))
	if ce.Field != "authorization_server.revocation_endpoint" {
		t.Errorf("Field = %q, want authorization_server.revocation_endpoint", ce.Field)
	}
	if !strings.Contains(ce.Error(), "authorization_server.revocation_endpoint") {
		t.Errorf("message does not name the field: %q", ce.Error())
	}
}

func TestParseMinimalFile(t *testing.T) {
	tg := mustParse(t, minimal)
	if tg.Version != "" || tg.AuthorizationServer.JWKSURI != "" || tg.ResourceServers["rs_a"].URL != "" {
		t.Errorf("optional members are not empty: %+v", tg)
	}
	if got := tg.Clients["short_lived"]; got != (config.Client{ID: "s", SecretEnv: "S_SECRET"}) {
		t.Errorf("clients.short_lived = %+v", got)
	}
	c := tg.Capabilities
	if c.ActorToken || c.ResourceParam || c.MayAct || c.Introspection || c.Revocation || c.MaxActDepth != nil {
		t.Errorf("capabilities default to false and null, got %+v", c)
	}
	depth := mustParse(t, minimal+"capabilities:\n  max_act_depth: 4\n")
	if depth.Capabilities.MaxActDepth == nil || *depth.Capabilities.MaxActDepth != 4 {
		t.Errorf("max_act_depth = %v, want 4", depth.Capabilities.MaxActDepth)
	}
}

func TestParseRejectsUnusableInput(t *testing.T) {
	mustParse(t, valid) // control: the same text without the fault is accepted
	pad := func(n int) string { return valid + "#" + strings.Repeat("x", n-len(valid)-2) + "\n" }
	if _, err := config.Parse([]byte(pad(config.MaxFileBytes))); err != nil {
		t.Errorf("a valid file of exactly MaxFileBytes was refused: %v", err)
	}
	bad := map[string]string{
		"empty":            "",
		"whitespace only":  " \n\t\n  \n",
		"comment only":     "# nothing here\n",
		"over the cap":     pad(config.MaxFileBytes + 1),
		"yaml syntax":      "name: [unclosed\nkind: authorization_server\n",
		"not a mapping":    "- just\n- a list\n",
		"two documents":    valid + "---\n" + valid,
		"second doc empty": valid + "---\nname: other\n",
	}
	for name, doc := range bad {
		tg, err := config.Parse([]byte(doc))
		if err == nil {
			t.Errorf("%s: Parse returned no error (%+v)", name, tg)
		}
		if tg != nil {
			t.Errorf("%s: Parse returned a target with its error", name)
		}
	}
}

func TestParseUnknownKey(t *testing.T) {
	cases := []struct{ old, new, field string }{
		{"name: keycloak-local\n", "name: keycloak-local\nowner: someone\n", "owner"},
		{"  jwks_uri:", "  userinfo_endpoint: http://localhost:8080/u\n  jwks_uri:", "authorization_server.userinfo_endpoint"},
		{"agent_a: {id: agent-a,", "agent_a: {id: agent-a, nickname: alpha,", "clients.agent_a.nickname"},
		{"user_1: {username: user-1,", "user_1: {username: user-1, email: none,", "users.user_1.email"},
		{"rs_a: {url:", "rs_a: {scopes: read, url:", "resource_servers.rs_a.scopes"},
		{"  may_act: true ", "  dpop: false\n  may_act: true ", "capabilities.dpop"},
	}
	for _, c := range cases {
		ce := fieldError(t, replace(t, valid, c.old, c.new))
		if ce.Field != c.field {
			t.Errorf("Field = %q, want %q", ce.Field, c.field)
		}
		if errors.Is(ce, config.ErrLiteralSecret) {
			t.Errorf("%s: an ordinary unknown key was reported as a literal secret", c.field)
		}
	}
}

func TestParseLiteralSecret(t *testing.T) {
	const secret = "s3cr3t-Value-9f2c"
	cases := []struct{ old, new, field string }{
		{"secret_env: ADC_AGENT_A_SECRET", "secret: " + secret, "clients.agent_a.secret"},
		{"secret_env: ADC_AGENT_A_SECRET", "secret_env: ADC_AGENT_A_SECRET, client_secret: " + secret, "clients.agent_a.client_secret"},
		{"secret_env: ADC_AGENT_B_SECRET", "secret_env: " + secret, "clients.agent_b.secret_env"},
		{"secret_env: ADC_AGENT_B_SECRET", "secret_env: adc_lower_case", "clients.agent_b.secret_env"},
		{"password_env: ADC_USER_1_PASSWORD", "password: " + secret, "users.user_1.password"},
		{"password_env: ADC_USER_1_PASSWORD", "password_env: ADC_USER_1_PASSWORD, user_password: " + secret, "users.user_1.user_password"},
		{"password_env: ADC_USER_1_PASSWORD", "password_env: \"" + secret + " with spaces\"", "users.user_1.password_env"},
	}
	for _, c := range cases {
		_, err := config.Parse([]byte(replace(t, valid, c.old, c.new)))
		if !errors.Is(err, config.ErrLiteralSecret) {
			t.Errorf("%s: error does not wrap ErrLiteralSecret: %v", c.field, err)
			continue
		}
		var ce *config.Error
		if !errors.As(err, &ce) {
			t.Errorf("%s: error is not a *config.Error: %v", c.field, err)
			continue
		}
		if ce.Field != c.field {
			t.Errorf("Field = %q, want %q", ce.Field, c.field)
		}
		if !strings.Contains(err.Error(), c.field) {
			t.Errorf("message does not name the field %q: %q", c.field, err.Error())
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(ce.Reason, secret) {
			t.Errorf("%s: the error repeats the secret value: %q", c.field, err.Error())
		}
	}
}

func TestParseMissingSecretEnvIsNotALiteralSecret(t *testing.T) {
	cases := []struct{ old, new, field string }{
		{"agent_b: {id: agent-b, secret_env: ADC_AGENT_B_SECRET}", "agent_b: {id: agent-b}", "clients.agent_b.secret_env"},
		{"secret_env: ADC_AGENT_A_SECRET", "secret_env: \"\"", "clients.agent_a.secret_env"},
		{"user_1: {username: user-1, password_env: ADC_USER_1_PASSWORD}", "user_1: {username: user-1}", "users.user_1.password_env"},
	}
	for _, c := range cases {
		ce := fieldError(t, replace(t, valid, c.old, c.new))
		if ce.Field != c.field {
			t.Errorf("Field = %q, want %q", ce.Field, c.field)
		}
		if errors.Is(ce, config.ErrLiteralSecret) {
			t.Errorf("%s: a missing value was reported as a literal secret", c.field)
		}
	}
}

func TestParseValidation(t *testing.T) {
	const issuer = "issuer: http://localhost:8080/realms/adc\n"
	const token = "  token_endpoint: http://localhost:8080/realms/adc/protocol/openid-connect/token\n"
	const introspection = "  introspection_endpoint: http://localhost:8080/realms/adc/protocol/openid-connect/token/introspect\n"
	const agentB = "  agent_b: {id: agent-b, secret_env: ADC_AGENT_B_SECRET}\n"
	const user1 = "  user_1: {username: user-1, password_env: ADC_USER_1_PASSWORD}\n"
	const rsB = "  rs_b: {url: http://localhost:9002, audience: http://localhost:9002}\n"
	cases := []struct{ name, old, new, field string }{
		{"empty name", "name: keycloak-local", "name: \"\"", "name"},
		{"unknown kind", "kind: authorization_server", "kind: resource_server", "kind"},
		{"no issuer", "  " + issuer, "", "authorization_server.issuer"},
		{"relative issuer", issuer, "issuer: /realms/adc\n", "authorization_server.issuer"},
		{"issuer without host", issuer, "issuer: \"http:///realms/adc\"\n", "authorization_server.issuer"},
		{"issuer with fragment", issuer, "issuer: \"http://localhost:8080/realms/adc#frag\"\n", "authorization_server.issuer"},
		{"issuer scheme", issuer, "issuer: ftp://localhost/realms/adc\n", "authorization_server.issuer"},
		{"no token endpoint", token, "", "authorization_server.token_endpoint"},
		{"token endpoint not a URL", token, "  token_endpoint: token\n", "authorization_server.token_endpoint"},
		{"bad jwks_uri", "jwks_uri: http://localhost:8080/realms/adc/protocol/openid-connect/certs", "jwks_uri: \"not a url\"", "authorization_server.jwks_uri"},
		{"bad introspection endpoint", introspection, "  introspection_endpoint: \"http://localhost:8080/i#x\"\n", "authorization_server.introspection_endpoint"},
		{"introspection without endpoint", introspection, "", "authorization_server.introspection_endpoint"},
		{"no agent_b", agentB, "", "clients.agent_b"},
		{"extra client", agentB, agentB + "  agent_c: {id: agent-c, secret_env: ADC_AGENT_C_SECRET}\n", "clients.agent_c"},
		{"empty client id", "agent_a: {id: agent-a,", "agent_a: {id: \"\",", "clients.agent_a.id"},
		{"no user_1", user1, "  user_9: {username: user-9, password_env: ADC_USER_9_PASSWORD}\n", "users.user_1"},
		{"extra user", user1, user1 + "  user_2: {username: user-2, password_env: ADC_USER_2_PASSWORD}\n", "users.user_2"},
		{"empty username", "username: user-1", "username: \"\"", "users.user_1.username"},
		{"no rs_b", rsB, "", "resource_servers.rs_b"},
		{"extra resource server", rsB, rsB + "  rs_c: {url: http://localhost:9003, audience: http://localhost:9003}\n", "resource_servers.rs_c"},
		{"empty audience", "rs_a: {url: http://localhost:9001, audience: http://localhost:9001}", "rs_a: {url: http://localhost:9001, audience: \"\"}", "resource_servers.rs_a.audience"},
		{"relative rs url", "rs_a: {url: http://localhost:9001,", "rs_a: {url: localhost-9001,", "resource_servers.rs_a.url"},
		{"depth zero", "max_act_depth: null", "max_act_depth: 0", "capabilities.max_act_depth"},
		{"depth negative", "max_act_depth: null", "max_act_depth: -3", "capabilities.max_act_depth"},
		{"authorised URL", "authorized_targets: []", "authorized_targets: [\"https://as.example\"]", "authorized_targets[0]"},
		{"authorised host with port", "authorized_targets: []", "authorized_targets: [as.example, \"as.example:8443\"]", "authorized_targets[1]"},
		{"authorised path", "authorized_targets: []", "authorized_targets: [as.example, b.example, as.example/realm]", "authorized_targets[2]"},
		{"authorised empty", "authorized_targets: []", "authorized_targets: [\"\"]", "authorized_targets[0]"},
	}
	for _, c := range cases {
		ce := fieldError(t, replace(t, valid, c.old, c.new))
		if ce.Field != c.field {
			t.Errorf("%s: Field = %q, want %q", c.name, ce.Field, c.field)
		}
		if ce.Reason == "" {
			t.Errorf("%s: empty Reason", c.name)
		}
	}
	ok := mustParse(t, replace(t, valid, "authorized_targets: []", "authorized_targets: [as.example, KC.Internal, 203.0.113.9, \"2001:db8::1\"]"))
	if !reflect.DeepEqual(ok.AuthorizedTargets, []string{"as.example", "KC.Internal", "203.0.113.9", "2001:db8::1"}) {
		t.Errorf("authorized_targets = %v", ok.AuthorizedTargets)
	}
}

func TestParseValidationFirstFailureWins(t *testing.T) {
	both := func(a, b [2]string) string { return replace(t, replace(t, valid, a[0], a[1]), b[0], b[1]) }
	name := [2]string{"name: keycloak-local", "name: \"\""}
	kind := [2]string{"kind: authorization_server", "kind: gateway"}
	token := [2]string{"  token_endpoint: http://localhost:8080/realms/adc/protocol/openid-connect/token\n", ""}
	agent := [2]string{"  agent_b: {id: agent-b, secret_env: ADC_AGENT_B_SECRET}\n", ""}
	user := [2]string{"username: user-1", "username: \"\""}
	aud := [2]string{"rs_b: {url: http://localhost:9002, audience: http://localhost:9002}", "rs_b: {url: http://localhost:9002, audience: \"\"}"}
	depth := [2]string{"max_act_depth: null", "max_act_depth: 0"}
	hosts := [2]string{"authorized_targets: []", "authorized_targets: [\"a/b\"]"}
	cases := []struct {
		a, b  [2]string
		field string
	}{
		{name, kind, "name"},
		{kind, token, "kind"},
		{token, agent, "authorization_server.token_endpoint"},
		{agent, user, "clients.agent_b"},
		{user, aud, "users.user_1.username"},
		{aud, depth, "resource_servers.rs_b.audience"},
		{depth, hosts, "capabilities.max_act_depth"},
	}
	for _, c := range cases {
		if ce := fieldError(t, both(c.a, c.b)); ce.Field != c.field {
			t.Errorf("Field = %q, want %q (the earlier rule)", ce.Field, c.field)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target.yaml")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := mustParse(t, valid); !reflect.DeepEqual(got, want) {
		t.Errorf("Load and Parse disagree:\n%+v\n%+v", got, want)
	}
	if tg, err := config.Load(filepath.Join(dir, "missing.yaml")); err == nil || tg != nil {
		t.Errorf("Load of a missing file = %v, %v", tg, err)
	}
	if tg, err := config.Load(dir); err == nil || tg != nil {
		t.Errorf("Load of a directory = %v, %v", tg, err)
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, []byte(valid+"#"+strings.Repeat("x", config.MaxFileBytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tg, err := config.Load(big); err == nil || tg != nil {
		t.Errorf("Load of a file over MaxFileBytes = %v, %v", tg, err)
	}
	broken := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(broken, []byte(replace(t, valid, "name: keycloak-local", "name: \"\"")), 0o600); err != nil {
		t.Fatal(err)
	}
	var ce *config.Error
	if _, err := config.Load(broken); !errors.As(err, &ce) || ce.Field != "name" {
		t.Errorf("Load of an invalid file: %v", err)
	}
}

func TestHosts(t *testing.T) {
	if got, want := mustParse(t, valid).Hosts(), []string{"localhost"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Hosts = %v, want %v", got, want)
	}
	doc := `name: hosts
kind: authorization_server
authorization_server:
  issuer: https://AS.Example.COM/realm
  token_endpoint: "https://as.example.com:8443/token"
  introspection_endpoint: "http://[::1]:9000/introspect"
  revocation_endpoint: http://10.0.0.5/revoke
  jwks_uri: https://keys.example.com/jwks
clients:
  agent_a: {id: a, secret_env: A_SECRET}
  agent_b: {id: b, secret_env: B_SECRET}
users:
  user_1: {username: u, password_env: U_PASSWORD}
resource_servers:
  rs_a: {url: "http://rs.example.com:9001/api", audience: "https://audience-only.example.com"}
  rs_b: {audience: urn:rs:b}
authorized_targets: [never-contacted.example.com]
`
	want := []string{"10.0.0.5", "::1", "as.example.com", "keys.example.com", "rs.example.com"}
	if got := mustParse(t, doc).Hosts(); !reflect.DeepEqual(got, want) {
		t.Errorf("Hosts = %v, want %v", got, want)
	}
}

func TestSupports(t *testing.T) {
	spec := mustParse(t, valid) // actor_token and resource_param false, no short_lived, rs_b.url set
	tiny := mustParse(t, minimal)
	all := mustParse(t, minimal+"capabilities: {actor_token: true, resource_param: true, may_act: true, introspection: false, revocation: false}\n")
	cases := []struct {
		tg   *config.Target
		name string
		want bool
	}{
		{spec, "actor_token", false}, {spec, "resource_param", false}, {spec, "may_act", true},
		{spec, "introspection", true}, {spec, "revocation", true},
		{spec, "short_lived_client", false}, {spec, "resource_server", true},
		{tiny, "may_act", false}, {tiny, "introspection", false}, {tiny, "revocation", false},
		{tiny, "short_lived_client", true}, {tiny, "resource_server", false},
		{all, "actor_token", true}, {all, "resource_param", true}, {all, "may_act", true},
		{spec, "", false}, {spec, "max_act_depth", false}, {spec, "ACTOR_TOKEN", false}, {all, "dpop", false},
	}
	for _, c := range cases {
		if got := c.tg.Supports(c.name); got != c.want {
			t.Errorf("%s: Supports(%q) = %v, want %v", c.tg.Name, c.name, got, c.want)
		}
	}
}

func TestSecrets(t *testing.T) {
	env := map[string]string{
		"ADC_AGENT_A_SECRET": "value-a-1f0e", "ADC_AGENT_B_SECRET": "value-b-77aa",
		"ADC_USER_1_PASSWORD": "value-u-90cd", "UNRELATED": "x",
	}
	getenv := func(k string) string { return env[k] }
	got, err := mustParse(t, valid).Secrets(getenv)
	if err != nil {
		t.Fatalf("Secrets: %v", err)
	}
	want := map[string]string{
		"ADC_AGENT_A_SECRET": "value-a-1f0e", "ADC_AGENT_B_SECRET": "value-b-77aa", "ADC_USER_1_PASSWORD": "value-u-90cd",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Secrets = %v, want %v", got, want)
	}

	delete(env, "ADC_USER_1_PASSWORD")
	env["ADC_AGENT_B_SECRET"] = ""
	got, err = mustParse(t, valid).Secrets(getenv)
	if !errors.Is(err, config.ErrMissingSecret) {
		t.Fatalf("error does not wrap ErrMissingSecret: %v", err)
	}
	if got != nil {
		t.Errorf("Secrets returned a map with its error: %v", got)
	}
	msg := err.Error()
	b, u := strings.Index(msg, "ADC_AGENT_B_SECRET"), strings.Index(msg, "ADC_USER_1_PASSWORD")
	if b < 0 || u < 0 || b > u {
		t.Errorf("message must list every missing variable, sorted: %q", msg)
	}
	if strings.Contains(msg, "ADC_AGENT_A_SECRET") || strings.Contains(msg, "value-a-1f0e") {
		t.Errorf("message names a variable that is set, or its value: %q", msg)
	}

	short, err := mustParse(t, minimal).Secrets(func(k string) string { return "v-" + k })
	if err != nil || len(short) != 4 || short["S_SECRET"] != "v-S_SECRET" {
		t.Errorf("Secrets with short_lived = %v, %v", short, err)
	}
}

func TestCapabilitiesMap(t *testing.T) {
	m := mustParse(t, valid).Capabilities.Map()
	want := map[string]any{
		"actor_token": false, "resource_param": false, "may_act": true,
		"introspection": true, "revocation": true, "max_act_depth": nil,
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("Map = %#v, want %#v", m, want)
	}
	if v, ok := m["max_act_depth"]; !ok || v != nil {
		t.Errorf("max_act_depth must be present and nil, got %#v (present %v)", v, ok)
	}
	four := 4
	deep := config.Capabilities{ActorToken: true, MaxActDepth: &four}.Map()
	if v, ok := deep["max_act_depth"].(int); !ok || v != 4 {
		t.Errorf("max_act_depth = %#v, want int 4", deep["max_act_depth"])
	}
	if deep["actor_token"] != true || deep["revocation"] != false || len(deep) != 6 {
		t.Errorf("Map = %#v", deep)
	}
}

// The fixtures write their target file with yaml.Marshal of a *config.Target.
func TestYAMLRoundTrip(t *testing.T) {
	four := 4
	built := &config.Target{
		Name: "fixture-good",
		Kind: config.KindAuthorizationServer,
		AuthorizationServer: config.AuthorizationServer{
			Issuer:                "http://127.0.0.1:40001",
			TokenEndpoint:         "http://127.0.0.1:40001/token",
			IntrospectionEndpoint: "http://127.0.0.1:40001/introspect",
			RevocationEndpoint:    "http://127.0.0.1:40001/revoke",
			JWKSURI:               "http://127.0.0.1:40001/jwks",
		},
		Clients: map[string]config.Client{
			"agent_a":     {ID: "agent-a", SecretEnv: "ADC_AGENT_A_SECRET"},
			"agent_b":     {ID: "agent-b", SecretEnv: "ADC_AGENT_B_SECRET"},
			"short_lived": {ID: "adc-short", SecretEnv: "ADC_SHORT_LIVED_SECRET"},
		},
		Users: map[string]config.User{"user_1": {Username: "user-1", PasswordEnv: "ADC_USER_1_PASSWORD"}},
		ResourceServers: map[string]config.ResourceServer{
			"rs_a": {URL: "http://127.0.0.1:40002", Audience: "http://127.0.0.1:40002"},
			"rs_b": {URL: "http://127.0.0.1:40003", Audience: "http://127.0.0.1:40003"},
		},
		Capabilities: config.Capabilities{
			ActorToken: true, ResourceParam: true, MayAct: true, Introspection: true, Revocation: true, MaxActDepth: &four,
		},
	}
	for name, tg := range map[string]*config.Target{"built": built, "spec example": mustParse(t, valid), "minimal": mustParse(t, minimal)} {
		first, err := yaml.Marshal(tg)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		back, err := config.Parse(first)
		if err != nil {
			t.Fatalf("%s: a marshalled target does not parse: %v\n%s", name, err, first)
		}
		second, err := yaml.Marshal(back)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		if string(first) != string(second) {
			t.Errorf("%s: round trip changed the target:\n%s\n---\n%s", name, first, second)
		}
		if back.Name != tg.Name || !reflect.DeepEqual(back.Clients, tg.Clients) || !reflect.DeepEqual(back.Capabilities, tg.Capabilities) {
			t.Errorf("%s: round trip lost data: %+v", name, back)
		}
	}
}
