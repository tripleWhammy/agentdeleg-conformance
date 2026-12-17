package config

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// validate is phase 2. The order of the checks is the contract's: the first failure is returned.
func (t *Target) validate() error {
	if t.Name == "" {
		return invalid("name", "must not be empty")
	}
	if t.Kind != KindAuthorizationServer {
		return invalid("kind", "must be "+KindAuthorizationServer)
	}
	if err := t.validateEndpoints(); err != nil {
		return err
	}
	if err := checkRoles("clients", t.Clients, []string{"agent_a", "agent_b"}, "short_lived"); err != nil {
		return err
	}
	for _, k := range []string{"agent_a", "agent_b", "short_lived"} {
		c, ok := t.Clients[k]
		if !ok {
			continue
		}
		if c.ID == "" {
			return invalid("clients."+k+".id", "must not be empty")
		}
		if c.SecretEnv == "" {
			return invalid("clients."+k+".secret_env", "must not be empty")
		}
	}
	if err := checkRoles("users", t.Users, []string{"user_1"}); err != nil {
		return err
	}
	if t.Users["user_1"].Username == "" {
		return invalid("users.user_1.username", "must not be empty")
	}
	if t.Users["user_1"].PasswordEnv == "" {
		return invalid("users.user_1.password_env", "must not be empty")
	}
	if err := checkRoles("resource_servers", t.ResourceServers, []string{"rs_a", "rs_b"}); err != nil {
		return err
	}
	for _, k := range []string{"rs_a", "rs_b"} {
		rs := t.ResourceServers[k]
		if rs.Audience == "" {
			return invalid("resource_servers."+k+".audience", "must not be empty")
		}
		if rs.URL != "" && !validURL(rs.URL) {
			return invalid("resource_servers."+k+".url", urlReason)
		}
	}
	if d := t.Capabilities.MaxActDepth; d != nil && *d < 1 {
		return invalid("capabilities.max_act_depth", "must be null or at least 1")
	}
	for i, host := range t.AuthorizedTargets {
		if !bareHost(host) {
			return invalid(fmt.Sprintf("authorized_targets[%d]", i), "must be a bare host: no scheme, path or port")
		}
	}
	return nil
}

func (t *Target) validateEndpoints() error {
	as := t.AuthorizationServer
	endpoints := []struct {
		key, value string
		required   bool
	}{
		{"issuer", as.Issuer, true},
		{"token_endpoint", as.TokenEndpoint, true},
		{"introspection_endpoint", as.IntrospectionEndpoint, false},
		{"revocation_endpoint", as.RevocationEndpoint, false},
		{"jwks_uri", as.JWKSURI, false},
	}
	for _, e := range endpoints {
		if (e.required || e.value != "") && !validURL(e.value) {
			return invalid("authorization_server."+e.key, urlReason)
		}
	}
	if t.Capabilities.Introspection && as.IntrospectionEndpoint == "" {
		return invalid("authorization_server.introspection_endpoint", "required when capabilities.introspection is true")
	}
	if t.Capabilities.Revocation && as.RevocationEndpoint == "" {
		return invalid("authorization_server.revocation_endpoint", "required when capabilities.revocation is true")
	}
	return nil
}

// checkRoles wants every required key, and no key beyond the required and optional ones.
func checkRoles[V any](section string, m map[string]V, required []string, optional ...string) error {
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return invalid(section+"."+k, "is required")
		}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !slices.Contains(required, k) && !slices.Contains(optional, k) {
			return invalid(section+"."+k, "is not a role the suite knows")
		}
	}
	return nil
}

func invalid(field, reason string) error { return &Error{Field: field, Reason: reason} }

const urlReason = "must be an absolute http or https URL with a host and no fragment"

func validURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && !strings.Contains(s, "#")
}

func bareHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	return s != "" && !strings.ContainsAny(s, "/:") && !strings.ContainsFunc(s, unicode.IsSpace)
}
