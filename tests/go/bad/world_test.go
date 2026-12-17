package bad_test

import (
	"errors"
	"net/http"
	"reflect"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/bad"
	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
)

func TestVariantsMatchData(t *testing.T) {
	want := expected(t)
	got := bad.Variants()
	var names []string
	for _, v := range got {
		names = append(names, v.Name)
	}
	if !reflect.DeepEqual(names, sortedKeys(want)) {
		t.Fatalf("Variants() names = %v, want %v (sorted, without %q)", names, sortedKeys(want), bad.Good)
	}
	for _, v := range got {
		exp := map[string]string{}
		for id, st := range v.Expect {
			exp[id] = string(st)
		}
		if !reflect.DeepEqual(exp, want[v.Name]) {
			t.Errorf("variant %s: Expect = %v, want %v", v.Name, exp, want[v.Name])
		}
	}
	// The caller owns what is returned.
	got[0].Name = "changed"
	for id := range got[1].Expect {
		got[1].Expect[id] = catalog.Pass
	}
	again := bad.Variants()
	if again[0].Name != names[0] {
		t.Errorf("a caller's change to a name shows in the next Variants() call")
	}
	for id, st := range again[1].Expect {
		if string(st) != want[again[1].Name][id] {
			t.Errorf("a caller's change to Expect shows in the next Variants() call (%s %s)", again[1].Name, id)
		}
	}
}

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestStartGoodWorld(t *testing.T) {
	r := start(t, bad.Good)
	tg := r.Target
	as := tg.AuthorizationServer

	if tg.Name != "fixture-good" || tg.Kind != config.KindAuthorizationServer {
		t.Errorf("name %q kind %q, want fixture-good %s", tg.Name, tg.Kind, config.KindAuthorizationServer)
	}
	if !loopback(as.Issuer) {
		t.Errorf("issuer %q, want http://127.0.0.1:<port>", as.Issuer)
	}
	for name, pair := range map[string][2]string{
		"token_endpoint":         {as.TokenEndpoint, as.Issuer + goodas.PathToken},
		"introspection_endpoint": {as.IntrospectionEndpoint, as.Issuer + goodas.PathIntrospect},
		"revocation_endpoint":    {as.RevocationEndpoint, as.Issuer + goodas.PathRevoke},
		"jwks_uri":               {as.JWKSURI, as.Issuer + goodas.PathJWKS},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %q, want %q", name, pair[0], pair[1])
		}
	}
	wantClients := map[string]config.Client{
		"agent_a":     {ID: "agent-a", SecretEnv: "ADC_AGENT_A_SECRET"},
		"agent_b":     {ID: "agent-b", SecretEnv: "ADC_AGENT_B_SECRET"},
		"short_lived": {ID: "adc-short", SecretEnv: "ADC_SHORT_LIVED_SECRET"},
	}
	if !reflect.DeepEqual(tg.Clients, wantClients) {
		t.Errorf("clients = %+v, want %+v", tg.Clients, wantClients)
	}
	wantUsers := map[string]config.User{"user_1": {Username: "user-1", PasswordEnv: "ADC_USER_1_PASSWORD"}}
	if !reflect.DeepEqual(tg.Users, wantUsers) {
		t.Errorf("users = %+v, want %+v", tg.Users, wantUsers)
	}
	if len(tg.ResourceServers) != 2 {
		t.Errorf("resource_servers has %d entries, want rs_a and rs_b", len(tg.ResourceServers))
	}
	urls := map[string]bool{as.Issuer: true, r.SinkURL: true}
	for _, key := range []string{"rs_a", "rs_b"} {
		rs := tg.ResourceServers[key]
		if !loopback(rs.URL) || rs.Audience != rs.URL {
			t.Errorf("%s: url %q audience %q, want http://127.0.0.1:<port> for both", key, rs.URL, rs.Audience)
		}
		urls[rs.URL] = true
	}
	if !loopback(r.SinkURL) || len(urls) != 4 {
		t.Errorf("want four distinct loopback servers (AS, rs_a, rs_b, sink); sink %q, distinct %d", r.SinkURL, len(urls))
	}
	c := tg.Capabilities
	if !c.ActorToken || !c.ResourceParam || !c.MayAct || !c.Introspection || !c.Revocation || c.MaxActDepth == nil || *c.MaxActDepth != 4 {
		t.Errorf("capabilities = %+v, want every flag true and max_act_depth 4", c)
	}
	if len(tg.AuthorizedTargets) != 0 {
		t.Errorf("authorized_targets = %v, want none", tg.AuthorizedTargets)
	}

	wantEnv := []string{"ADC_AGENT_A_SECRET", "ADC_AGENT_B_SECRET", "ADC_SHORT_LIVED_SECRET", "ADC_USER_1_PASSWORD"}
	if !reflect.DeepEqual(sortedKeys(r.Env), wantEnv) {
		t.Errorf("Env names = %v, want %v", sortedKeys(r.Env), wantEnv)
	}
	distinct := map[string]bool{}
	for name, v := range r.Env {
		if !hex32.MatchString(v) {
			t.Errorf("Env[%s] is not 32 lower-case hex characters", name)
		}
		distinct[v] = true
	}
	if len(distinct) != len(r.Env) {
		t.Errorf("two secrets of one start are equal")
	}

	// The target is a valid target file.
	raw, err := yaml.Marshal(tg)
	if err != nil {
		t.Fatalf("yaml.Marshal(Target): %v", err)
	}
	for name, v := range r.Env {
		if regexp.MustCompile(regexp.QuoteMeta(v)).Match(raw) {
			t.Errorf("the marshalled target contains the value of %s", name)
		}
	}
	parsed, err := config.Parse(raw)
	if err != nil {
		t.Fatalf("config.Parse(marshalled Target): %v\n%s", err, raw)
	}
	if parsed.Name != tg.Name || parsed.Kind != tg.Kind || parsed.AuthorizationServer != tg.AuthorizationServer ||
		!reflect.DeepEqual(parsed.Clients, tg.Clients) || !reflect.DeepEqual(parsed.Users, tg.Users) ||
		!reflect.DeepEqual(parsed.ResourceServers, tg.ResourceServers) || !reflect.DeepEqual(parsed.Capabilities, tg.Capabilities) {
		t.Errorf("the target does not survive a YAML round trip:\n got %+v\nwant %+v", parsed, tg)
	}
	secrets, err := tg.Secrets(func(name string) string { return r.Env[name] })
	if err != nil || !reflect.DeepEqual(secrets, r.Env) {
		t.Errorf("Target.Secrets(Env) = %d entries, %v; want Env itself", len(secrets), err)
	}
	if hosts := tg.Hosts(); !reflect.DeepEqual(hosts, []string{"127.0.0.1"}) {
		t.Errorf("Hosts() = %v, want [127.0.0.1]", hosts)
	}

	// Everything answers.
	w := worldOf(t, r)
	pw := w.passwordGrant("agent_a")
	w.token(pw, "password grant for user_1 through agent_a")
	if pw.body["scope"] != "read write" {
		t.Errorf("password grant scope = %v, want \"read write\"", pw.body["scope"])
	}
	for _, key := range []string{"rs_a", "rs_b"} {
		if got := w.resource(key, ""); got.status != http.StatusUnauthorized {
			t.Errorf("GET %s /resource without a token: status %d, want 401", key, got.status)
		}
	}
	for name, u := range map[string]string{"metadata": as.Issuer + goodas.PathMetadata, "jwks": as.JWKSURI, "sink": r.SinkURL + "/echo"} {
		res, err := httpClient.Get(u)
		if err != nil {
			t.Errorf("GET %s: %v", name, err)
			continue
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Errorf("GET %s: status %d, want 200", name, res.StatusCode)
		}
	}

	// "" is the good world too.
	if again := start(t, ""); again.Target.Name != "fixture-good" {
		t.Errorf("Start(\"\") target name = %q, want fixture-good", again.Target.Name)
	}
}

// The registry of shared.md section 7, seen from outside.
func TestWorldBehaviour(t *testing.T) {
	r := start(t, bad.Good)
	w := worldOf(t, r)
	rsA, rsB := r.Target.ResourceServers["rs_a"].Audience, r.Target.ResourceServers["rs_b"].Audience

	subject := w.userToken("agent_a")
	c := payload(t, subject)
	mayAct, _ := c["may_act"].(map[string]any)
	if c["sub"] != "user-1" || c["scope"] != "read write" || mayAct["sub"] != "agent-a" {
		t.Errorf("user token: sub %v scope %v may_act %v; want user-1, \"read write\", {sub: agent-a}", c["sub"], c["scope"], c["may_act"])
	}

	// Who may request which resource server.
	exchange := func(clientKey, audience string) resp {
		return w.tokenRequest(clientKey, "grant_type", grantExchange, "subject_token", subject, "subject_token_type", typeAccess, "audience", audience)
	}
	for _, tc := range []struct {
		client, audience string
		ok               bool
	}{
		{"agent_a", rsA, true}, {"agent_a", rsB, true}, {"agent_b", rsB, true}, {"agent_b", rsA, false},
		{"short_lived", rsA, true}, {"short_lived", rsB, true}, {"agent_a", r.SinkURL, false},
	} {
		got := exchange(tc.client, tc.audience)
		if tc.ok && got.status != http.StatusOK {
			t.Errorf("%s asks for %s: status %d (%s), want 200", tc.client, tc.audience, got.status, got.raw)
		}
		if !tc.ok && (got.status != http.StatusBadRequest || got.body["error"] != "invalid_target") {
			t.Errorf("%s asks for %s: status %d (%s), want 400 invalid_target", tc.client, tc.audience, got.status, got.raw)
		}
	}

	// Token lifetimes.
	if got := w.tokenRequest("short_lived", "grant_type", "client_credentials"); got.body["expires_in"] != float64(1) {
		t.Errorf("short_lived expires_in = %v, want 1", got.body["expires_in"])
	}
	if got := w.tokenRequest("agent_b", "grant_type", "client_credentials"); got.body["expires_in"] != float64(300) {
		t.Errorf("agent_b expires_in = %v, want 300", got.body["expires_in"])
	}

	// may_act names agent-a only.
	if got := w.hop("agent_b", subject, rsB); got.status != http.StatusBadRequest {
		t.Errorf("agent_b acts directly on user_1's token: status %d, want 400", got.status)
	}

	// rs_a: current actor agent-a, and the downstream call to the sink works.
	forA := w.mustHop("agent_a", subject, rsA)
	if got := w.resource("rs_a", forA); got.status != http.StatusOK || got.body["actor"] != "agent-a" || got.body["downstream"] != true {
		t.Errorf("rs_a with current actor agent-a: status %d (%s), want 200, actor agent-a, downstream true", got.status, got.raw)
	}
	if got := w.resource("rs_b", forA); got.status != http.StatusUnauthorized {
		t.Errorf("rs_b with a token for rs_a: status %d, want 401", got.status)
	}

	// rs_b: current actor agent-b only, no downstream call.
	t1 := w.mustHop("agent_a", subject, "agent-b")
	currentB := w.mustHop("agent_b", t1, rsB)
	if got := w.resource("rs_b", currentB); got.status != http.StatusOK || got.body["actor"] != "agent-b" || got.body["downstream"] != false {
		t.Errorf("rs_b with current actor agent-b: status %d (%s), want 200, actor agent-b, downstream false", got.status, got.raw)
	}
	if got := w.resource("rs_b", w.mustHop("agent_a", subject, rsB)); got.status != http.StatusForbidden {
		t.Errorf("rs_b with current actor agent-a: status %d, want 403", got.status)
	}
	t2 := w.mustHop("agent_b", t1, "agent-a")
	priorB := w.mustHop("agent_a", t2, rsB) // chain: agent-a, agent-b, agent-a
	if got := w.resource("rs_b", priorB); got.status != http.StatusForbidden {
		t.Errorf("rs_b with current actor agent-a and prior actor agent-b: status %d, want 403", got.status)
	}

	// max_act_depth 4: the fifth hop is refused.
	t3 := w.mustHop("agent_a", t2, "agent-b")
	t4 := w.mustHop("agent_b", t3, "agent-a")
	if got := w.hop("agent_a", t4, "agent-b"); got.status != http.StatusBadRequest {
		t.Errorf("fifth hop: status %d, want 400", got.status)
	}
}

func TestEveryVariantStarts(t *testing.T) {
	want := expected(t)
	for _, name := range sortedKeys(want) {
		t.Run(name, func(t *testing.T) {
			r := start(t, name)
			if r.Target.Name != "fixture-"+name {
				t.Errorf("target name = %q, want fixture-%s", r.Target.Name, name)
			}
			w := worldOf(t, r)
			pw := w.passwordGrant("agent_a")
			subject := w.token(pw, "password grant")
			rsB := r.Target.ResourceServers["rs_b"].Audience
			ex := w.tokenRequest("agent_a", "grant_type", grantExchange, "subject_token", subject, "subject_token_type", typeAccess)
			w.token(ex, "exchange")

			// One probe per place a mutation can live: the token response, and both resource servers.
			_, hasScope := pw.body["scope"]
			if hasScope == (name == "no-scope-in-response") {
				t.Errorf("password response has scope: %v", hasScope)
			}
			_, hasType := ex.body["issued_token_type"]
			if hasType == (name == "no-issued-token-type") {
				t.Errorf("exchange response has issued_token_type: %v", hasType)
			}
			t1 := w.mustHop("agent_a", subject, "agent-b")
			t2 := w.mustHop("agent_b", t1, "agent-a")
			priorB := w.mustHop("agent_a", t2, rsB)
			wantStatus := http.StatusForbidden
			if name == "rs-uses-prior-actor" {
				wantStatus = http.StatusOK
			}
			if got := w.resource("rs_b", priorB); got.status != wantStatus {
				t.Errorf("rs_b with current actor agent-a and prior actor agent-b: status %d, want %d", got.status, wantStatus)
			}
			if got := w.tokenRequest("agent_b", "grant_type", grantExchange, "subject_token", t1, "subject_token_type", typeAccess, "audience", rsB); got.status != http.StatusOK {
				t.Errorf("agent_b exchanges the hop-1 token for rs_b: status %d", got.status)
			}
			r.Close()
			if _, err := httpClient.Get(r.Target.AuthorizationServer.JWKSURI); err == nil {
				t.Errorf("the authorization server still answers after Close")
			}
		})
	}
}

func TestStartsAreIndependent(t *testing.T) {
	a, b := start(t, bad.Good), start(t, bad.Good)
	if a.Target.AuthorizationServer.Issuer == b.Target.AuthorizationServer.Issuer || a.SinkURL == b.SinkURL {
		t.Errorf("two starts share an address")
	}
	if len(a.Env) == 0 {
		t.Fatalf("Env is empty")
	}
	for name, v := range a.Env {
		if v == b.Env[name] {
			t.Errorf("two starts share the value of %s: secrets must be random per start", name)
		}
	}
	// One world's secret does not work in the other.
	wa, wb := worldOf(t, a), worldOf(t, b)
	wa.userToken("agent_a")
	crossed := &world{t: t, target: b.Target, env: a.Env}
	if got := crossed.passwordGrant("agent_a"); got.status != http.StatusUnauthorized {
		t.Errorf("world b accepts world a's client secret: status %d, want 401", got.status)
	}
	// A token of one world is not a token of the other.
	if got := wb.tokenRequest("agent_a", "grant_type", grantExchange, "subject_token", wa.userToken("agent_a"), "subject_token_type", typeAccess); got.status != http.StatusBadRequest {
		t.Errorf("world b accepts world a's token: status %d, want 400", got.status)
	}
}

func TestStartUnknownVariant(t *testing.T) {
	for _, name := range []string{"no-such-variant", "GOOD", "good ", "rs-uses-prior-actor,ignore-may-act"} {
		r, err := bad.Start(name)
		if r != nil || !errors.Is(err, bad.ErrUnknownVariant) {
			t.Errorf("Start(%q) = %v, %v; want nil and an error wrapping ErrUnknownVariant", name, r, err)
		}
		if r != nil {
			r.Close()
		}
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	r, err := bad.Start(bad.Good)
	if err != nil || r == nil {
		t.Fatalf("Start: %v", err)
	}
	urls := []string{
		r.Target.AuthorizationServer.JWKSURI,
		r.Target.ResourceServers["rs_a"].URL + "/resource",
		r.Target.ResourceServers["rs_b"].URL + "/resource",
		r.SinkURL + "/echo",
	}
	for _, u := range urls {
		res, err := httpClient.Get(u)
		if err != nil {
			t.Fatalf("GET %s before Close: %v", u, err)
		}
		res.Body.Close()
	}
	r.Close()
	r.Close()
	for _, u := range urls {
		if res, err := httpClient.Get(u); err == nil {
			res.Body.Close()
			t.Errorf("GET %s still answers after Close", u)
		}
	}
}
