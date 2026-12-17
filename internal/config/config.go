// Package config loads and validates a target file (FR-6).
package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
)

// MaxFileBytes is the largest target file Load and Parse accept.
const MaxFileBytes = 1 << 20

// KindAuthorizationServer is the only target kind in v1.
const KindAuthorizationServer = "authorization_server"

// ErrLiteralSecret is wrapped by the error for a secret or password written in the file.
var ErrLiteralSecret = errors.New("literal secret in target file")

// ErrMissingSecret is wrapped by the error Secrets returns for unset environment variables.
var ErrMissingSecret = errors.New("secret environment variable not set")

// Error is a validation error for one field of the target file.
type Error struct {
	Field  string // dotted path as written in the file, for example "clients.agent_a.secret"
	Reason string
	Err    error // optional sentinel, for example ErrLiteralSecret
}

func (e *Error) Error() string { return "config: " + e.Field + ": " + e.Reason }

func (e *Error) Unwrap() error { return e.Err }

// Target is one target file.
type Target struct {
	Name                string                    `yaml:"name"`
	Version             string                    `yaml:"version"`
	Kind                string                    `yaml:"kind"`
	AuthorizationServer AuthorizationServer       `yaml:"authorization_server"`
	Clients             map[string]Client         `yaml:"clients"`
	Users               map[string]User           `yaml:"users"`
	ResourceServers     map[string]ResourceServer `yaml:"resource_servers"`
	Capabilities        Capabilities              `yaml:"capabilities"`
	AuthorizedTargets   []string                  `yaml:"authorized_targets"`
}

// AuthorizationServer holds the endpoints the suite calls.
type AuthorizationServer struct {
	Issuer                string `yaml:"issuer"`
	TokenEndpoint         string `yaml:"token_endpoint"`
	IntrospectionEndpoint string `yaml:"introspection_endpoint,omitempty"`
	RevocationEndpoint    string `yaml:"revocation_endpoint,omitempty"`
	JWKSURI               string `yaml:"jwks_uri,omitempty"`
}

// Client is an OAuth client; SecretEnv names the environment variable that holds its secret.
type Client struct {
	ID        string `yaml:"id"`
	SecretEnv string `yaml:"secret_env"`
}

// User is a resource owner; PasswordEnv names the environment variable that holds the password.
type User struct {
	Username    string `yaml:"username"`
	PasswordEnv string `yaml:"password_env"`
}

// ResourceServer is a resource server the tokens are requested for.
type ResourceServer struct {
	URL      string `yaml:"url,omitempty"`
	Audience string `yaml:"audience"`
}

// Capabilities are the operator's honest statements about the target.
type Capabilities struct {
	ActorToken    bool `yaml:"actor_token"`
	ResourceParam bool `yaml:"resource_param"`
	MayAct        bool `yaml:"may_act"`
	Introspection bool `yaml:"introspection"`
	Revocation    bool `yaml:"revocation"`
	MaxActDepth   *int `yaml:"max_act_depth"`
}

// Parse decodes and validates a target file.
func Parse(data []byte) (*Target, error) {
	t, err := decode(data)
	if err != nil {
		return nil, err
	}
	if err := t.validate(); err != nil {
		return nil, err
	}
	return t, nil
}

// Load reads path and calls Parse.
func Load(path string) (*Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer func() { _ = f.Close() }() // read only
	// One byte over the cap is enough for Parse to refuse the file.
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return Parse(data)
}

// Hosts returns the sorted, unique host names (no port) of every URL the suite may contact.
func (t *Target) Hosts() []string {
	as := t.AuthorizationServer
	var hosts []string
	for _, raw := range []string{
		as.Issuer, as.TokenEndpoint, as.IntrospectionEndpoint, as.RevocationEndpoint, as.JWKSURI,
		t.ResourceServers["rs_a"].URL, t.ResourceServers["rs_b"].URL,
	} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		hosts = append(hosts, strings.ToLower(u.Hostname()))
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// Supports reports whether the target meets one catalogue requirement.
func (t *Target) Supports(requirement string) bool {
	switch requirement {
	case "actor_token":
		return t.Capabilities.ActorToken
	case "resource_param":
		return t.Capabilities.ResourceParam
	case "may_act":
		return t.Capabilities.MayAct
	case "introspection":
		return t.Capabilities.Introspection
	case "revocation":
		return t.Capabilities.Revocation
	case "short_lived_client":
		_, ok := t.Clients["short_lived"]
		return ok
	case "resource_server":
		return t.ResourceServers["rs_b"].URL != ""
	}
	return false
}

// Secrets resolves every secret_env and password_env through getenv.
func (t *Target) Secrets(getenv func(string) string) (map[string]string, error) {
	var names []string
	for _, c := range t.Clients {
		names = append(names, c.SecretEnv)
	}
	for _, u := range t.Users {
		names = append(names, u.PasswordEnv)
	}
	slices.Sort(names)
	names = slices.Compact(names)

	values := make(map[string]string, len(names))
	var missing []string
	for _, name := range names {
		if v := getenv(name); v != "" {
			values[name] = v
		} else {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("config: %w: %s", ErrMissingSecret, strings.Join(missing, ", "))
	}
	return values, nil
}

// Map returns the capabilities as recorded in results.json.
func (c Capabilities) Map() map[string]any {
	var depth any
	if c.MaxActDepth != nil {
		depth = *c.MaxActDepth
	}
	return map[string]any{
		"actor_token":    c.ActorToken,
		"resource_param": c.ResourceParam,
		"may_act":        c.MayAct,
		"introspection":  c.Introspection,
		"revocation":     c.Revocation,
		"max_act_depth":  depth,
	}
}
