// Package keycloak_test checks the Keycloak target without Docker: the files are well formed and
// honest. Running the suite against a live Keycloak is the opt-in test in deploy/compose/keycloak.
package keycloak_test

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
)

const root = "../../../"

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(root + path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return data
}

// ADC-AC-15, the part that needs no Docker: the stored target is an honest authorization_server.
func TestO8AC15_ExampleTargetLoadsWithHonestCapabilities(t *testing.T) {
	tg, err := config.Load(root + "targets/examples/keycloak.yaml")
	if err != nil {
		t.Fatalf("targets/examples/keycloak.yaml: %v", err)
	}
	if tg.Kind != config.KindAuthorizationServer {
		t.Errorf("kind = %q, want %q", tg.Kind, config.KindAuthorizationServer)
	}
	if tg.Version != "26.7" {
		t.Errorf("version = %q, want 26.7", tg.Version)
	}
	c := tg.Capabilities
	if c.ActorToken || c.ResourceParam {
		t.Errorf("actor_token=%v resource_param=%v: Keycloak 26.7 supports neither", c.ActorToken, c.ResourceParam)
	}
	if !c.MayAct || !c.Introspection || !c.Revocation {
		t.Errorf("may_act=%v introspection=%v revocation=%v, want all true", c.MayAct, c.Introspection, c.Revocation)
	}
	if got := tg.Hosts(); len(got) != 1 || got[0] != "localhost" {
		t.Errorf("hosts = %v, want only localhost", got)
	}
	for _, u := range []string{tg.AuthorizationServer.Issuer, tg.AuthorizationServer.TokenEndpoint, tg.AuthorizationServer.IntrospectionEndpoint, tg.AuthorizationServer.RevocationEndpoint} {
		if !strings.HasPrefix(u, "http://localhost:8080/realms/adc") {
			t.Errorf("endpoint %q is not in the adc realm on localhost:8080", u)
		}
	}
	if len(tg.AuthorizedTargets) != 0 {
		t.Errorf("authorized_targets = %v, want none in an example", tg.AuthorizedTargets)
	}
}

func TestComposeFilePinsTheImageByDigest(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			Image       string   `yaml:"image"`
			Command     any      `yaml:"command"`
			Ports       []string `yaml:"ports"`
			Environment any      `yaml:"environment"`
			Volumes     []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	data := read(t, "deploy/compose/keycloak/compose.yaml")
	if err := yaml.Unmarshal(data, &compose); err != nil {
		t.Fatalf("compose.yaml: %v", err)
	}
	kc, ok := compose.Services["keycloak"]
	if !ok {
		t.Fatalf("compose.yaml has no service named keycloak")
	}
	if !regexp.MustCompile(`^quay\.io/keycloak/keycloak(:26\.7[.0-9]*)?@sha256:[0-9a-f]{64}$`).MatchString(kc.Image) {
		t.Errorf("image %q is not quay.io/keycloak/keycloak 26.7 pinned by digest", kc.Image)
	}
	text := string(data)
	for _, want := range []string{"start-dev", "--import-realm", "token-exchange", "127.0.0.1:8080:8080"} {
		if !strings.Contains(text, want) {
			t.Errorf("compose.yaml lacks %q", want)
		}
	}
	if regexp.MustCompile(`(?i)(password|secret)\s*[:=]\s*["']?[A-Za-z0-9]{6,}`).MatchString(text) {
		t.Errorf("compose.yaml holds a literal password or secret: take them from the environment")
	}
}

func TestRealmImportHasTheRolesAndNoLiteralSecret(t *testing.T) {
	var realm struct {
		Realm   string `json:"realm"`
		Enabled bool   `json:"enabled"`
		Clients []struct {
			ClientID                  string `json:"clientId"`
			Secret                    string `json:"secret"`
			DirectAccessGrantsEnabled bool   `json:"directAccessGrantsEnabled"`
			ServiceAccountsEnabled    bool   `json:"serviceAccountsEnabled"`
			PublicClient              bool   `json:"publicClient"`
		} `json:"clients"`
		Users []struct {
			Username    string `json:"username"`
			Credentials []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"credentials"`
		} `json:"users"`
	}
	if err := json.Unmarshal(read(t, "deploy/compose/keycloak/realm-adc.json"), &realm); err != nil {
		t.Fatalf("realm-adc.json: %v", err)
	}
	if realm.Realm != "adc" || !realm.Enabled {
		t.Errorf("realm %q enabled=%v, want adc and enabled", realm.Realm, realm.Enabled)
	}
	placeholder := regexp.MustCompile(`^\$\{[A-Z][A-Z0-9_]*\}$`)
	found := map[string]bool{}
	for _, c := range realm.Clients {
		found[c.ClientID] = true
		if c.ClientID != "agent-a" && c.ClientID != "agent-b" {
			continue
		}
		if c.PublicClient || !c.DirectAccessGrantsEnabled || !c.ServiceAccountsEnabled {
			t.Errorf("%s: must be confidential with the password and client-credentials grants enabled", c.ClientID)
		}
		if !placeholder.MatchString(c.Secret) {
			t.Errorf("%s: the secret must be an environment placeholder such as ${ADC_AGENT_A_SECRET}", c.ClientID)
		}
	}
	if !found["agent-a"] || !found["agent-b"] {
		t.Errorf("realm clients %v lack agent-a or agent-b", found)
	}
	user := false
	for _, u := range realm.Users {
		if u.Username != "user-1" {
			continue
		}
		user = true
		if len(u.Credentials) != 1 || !placeholder.MatchString(u.Credentials[0].Value) {
			t.Errorf("user-1: the password must be an environment placeholder such as ${ADC_USER_1_PASSWORD}")
		}
	}
	if !user {
		t.Errorf("realm has no user-1")
	}
}

func TestOptInWorkflowAndLiveTest(t *testing.T) {
	// A published copy drops ci/ and does not install ci/github/keycloak.yml; the live test stays.
	if _, err := os.Stat(root + "ci"); err == nil {
		checkOptInWorkflow(t)
	}
	live := string(read(t, "deploy/compose/keycloak/keycloak_test.go"))
	if !strings.HasPrefix(live, "//go:build keycloak") {
		t.Errorf("deploy/compose/keycloak/keycloak_test.go must start with the keycloak build tag")
	}
	for _, want := range []string{"10 * time.Minute", "authorization_server"} {
		if !strings.Contains(live, want) {
			t.Errorf("the live test lacks %q", want)
		}
	}
}

// checkOptInWorkflow checks ci/github/keycloak.yml: pull_request only, read-only, pinned, opt-in.
func checkOptInWorkflow(t *testing.T) {
	t.Helper()
	var wf struct {
		On          any               `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
	}
	data := read(t, "ci/github/keycloak.yml")
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("ci/github/keycloak.yml: %v", err)
	}
	switch on := wf.On.(type) {
	case string:
		if on != "pull_request" {
			t.Errorf("trigger %q, want pull_request only", on)
		}
	case map[string]any:
		if len(on) != 1 || !hasKey(on, "pull_request") {
			t.Errorf("triggers %v, want pull_request only", on)
		}
	default:
		t.Errorf("trigger %v, want pull_request only", wf.On)
	}
	if wf.Permissions["contents"] != "read" || len(wf.Permissions) != 1 {
		t.Errorf("permissions %v, want contents: read only", wf.Permissions)
	}
	text := string(data)
	uses := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`).FindAllStringSubmatch(text, -1)
	if len(uses) == 0 {
		t.Errorf("the workflow uses no action at all")
	}
	for _, u := range uses {
		if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(u[1]) {
			t.Errorf("action %q is not pinned to a commit SHA", u[1])
		}
	}
	for _, want := range []string{"-tags=keycloak", "deploy/compose/keycloak", "labels"} {
		if !strings.Contains(text, want) {
			t.Errorf("the workflow lacks %q (it is opt-in, by pull-request label)", want)
		}
	}
}

func hasKey(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}
