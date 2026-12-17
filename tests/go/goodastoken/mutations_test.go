package goodastoken_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
)

// Each mutation switches off exactly one check: the mutated server flips that rule, and the rules
// next to it still hold.
func TestMutations(t *testing.T) {
	t.Run(goodas.MutIgnoreActorTokenType, func(t *testing.T) {
		w := newWorld(t, goodas.MutIgnoreActorTokenType)
		subject, actor := w.password("agent-a", "user-1"), w.clientToken("agent-a")
		r := w.post("agent-a", xform(subject, "actor_token", actor))
		if got := chain(claims(t, w.token(r, "actor_token without actor_token_type"))); !equalStrings(got, []string{"agent-a"}) {
			t.Errorf("act chain = %v, want [agent-a]", got)
		}
		wantErrorNamed(t, "actor_token_type without actor_token", w.post("agent-a", xform(subject, "actor_token_type", typeAccess)), http.StatusBadRequest, "invalid_request")
		wantErrorNamed(t, "actor_token_type id_token", w.post("agent-a", xform(subject, "actor_token", actor, "actor_token_type", typeIDToken)), http.StatusBadRequest, "invalid_request")
		wantErrorNamed(t, "forged actor token without type", w.post("agent-a", xform(subject, "actor_token", forge(t, w.forgedClaims("agent-a", "agent-a", time.Hour)))), http.StatusBadRequest, "invalid_request")
	})

	t.Run(goodas.MutTrustAnyIssuer, func(t *testing.T) {
		w := newWorld(t, goodas.MutTrustAnyIssuer)
		subject := w.password("agent-a", "user-1")
		forged := forge(t, w.forgedClaims("agent-a", "agent-a", time.Hour))
		r := w.post("agent-a", withActor(xform(subject), forged))
		if got := chain(claims(t, w.token(r, "actor token signed by an unknown key"))); !equalStrings(got, []string{"agent-a"}) {
			t.Errorf("act chain = %v, want [agent-a]", got)
		}
		wantErrorNamed(t, "forged subject token", w.post("agent-a", xform(forge(t, w.forgedClaims("user-1", "agent-a", time.Hour)))), http.StatusBadRequest, "invalid_request")
		wantErrorNamed(t, "forged actor token of another client", w.post("agent-a", withActor(xform(subject), forge(t, w.forgedClaims("agent-b", "agent-b", time.Hour)))), http.StatusBadRequest, "invalid_request")
		wantErrorNamed(t, "forged actor token that is expired", w.post("agent-a", withActor(xform(subject), forge(t, w.forgedClaims("agent-a", "agent-a", -time.Minute)))), http.StatusBadRequest, "invalid_request")
		wantErrorNamed(t, "forged actor token not named by may_act", w.post("agent-b", withActor(xform(subject), forge(t, w.forgedClaims("agent-b", "agent-b", time.Hour)))), http.StatusBadRequest, "invalid_request")
		wantErrorNamed(t, "actor token that is not a JWT", w.post("agent-a", withActor(xform(subject), "not-a-jwt")), http.StatusBadRequest, "invalid_request")
	})

	t.Run(goodas.MutNoScopeInResponse, func(t *testing.T) {
		w := newWorld(t, goodas.MutNoScopeInResponse)
		r := w.post("agent-a", form("grant_type", "password", "username", "user-1", "password", "pw-1"))
		subject := w.token(r, "password grant")
		if _, ok := r.body["scope"]; ok {
			t.Errorf("password response carries scope")
		}
		r = w.post("agent-a", xform(subject, "scope", "read"))
		tok := w.token(r, "exchange")
		if _, ok := r.body["scope"]; ok {
			t.Errorf("exchange response carries scope")
		}
		if c := claims(t, tok); c["scope"] != "read" {
			t.Errorf("token scope claim = %v, want read (only the response member is dropped)", c["scope"])
		}
		if r.body["issued_token_type"] != typeAccess {
			t.Errorf("issued_token_type = %v, want it unchanged", r.body["issued_token_type"])
		}
		wantErrorNamed(t, "scope widening", w.post("agent-a", xform(subject, "scope", "read admin")), http.StatusBadRequest, "invalid_scope")
	})

	t.Run(goodas.MutNoIssuedTokenType, func(t *testing.T) {
		w := newWorld(t, goodas.MutNoIssuedTokenType)
		r := w.post("agent-a", xform(w.password("agent-a", "user-1")))
		w.token(r, "exchange")
		if _, ok := r.body["issued_token_type"]; ok {
			t.Errorf("exchange response carries issued_token_type")
		}
		if r.body["token_type"] != "Bearer" || r.body["scope"] != "read write" {
			t.Errorf("token_type %v scope %v, want them unchanged", r.body["token_type"], r.body["scope"])
		}
	})

	t.Run(goodas.MutAcceptMissingSubjectType, func(t *testing.T) {
		w := newWorld(t, goodas.MutAcceptMissingSubjectType)
		subject := w.password("agent-a", "user-1")
		f := xform(subject)
		f.Del("subject_token_type")
		if c := claims(t, w.token(w.post("agent-a", f), "exchange without subject_token_type")); c["sub"] != "user-1" {
			t.Errorf("sub = %v, want user-1", c["sub"])
		}
		wantErrorNamed(t, "subject_token_type id_token", w.post("agent-a", xform(subject, "subject_token_type", typeIDToken)), http.StatusBadRequest, "invalid_request")
		f = xform(subject)
		f.Del("subject_token")
		wantErrorNamed(t, "no subject_token", w.post("agent-a", f), http.StatusBadRequest, "invalid_request")
		f.Del("subject_token_type")
		wantErrorNamed(t, "no subject_token and no type", w.post("agent-a", f), http.StatusBadRequest, "invalid_request")
	})

	t.Run(goodas.MutInvalidGrantOnMissingSubj, func(t *testing.T) {
		w := newWorld(t, goodas.MutInvalidGrantOnMissingSubj)
		subject := w.password("agent-a", "user-1")
		f := xform(subject)
		f.Del("subject_token")
		wantErrorNamed(t, "no subject_token", w.post("agent-a", f), http.StatusBadRequest, "invalid_grant")
		f.Del("subject_token_type")
		wantErrorNamed(t, "no subject_token and no type (rule 1 is checked first)", w.post("agent-a", f), http.StatusBadRequest, "invalid_grant")
		f = xform(subject)
		f.Del("subject_token_type")
		wantErrorNamed(t, "no subject_token_type", w.post("agent-a", f), http.StatusBadRequest, "invalid_request")
		wantErrorNamed(t, "garbage subject token", w.post("agent-a", xform("not-a-jwt")), http.StatusBadRequest, "invalid_request")
		if r := w.post("agent-a", xform(subject)); r.status != http.StatusOK {
			t.Errorf("valid exchange: status %d", r.status)
		}
	})

	t.Run(goodas.MutAcceptExpiredSubject, func(t *testing.T) {
		w := newWorld(t, goodas.MutAcceptExpiredSubject)
		subject := w.password("adc-short", "user-2")
		w.clock.Add(time.Minute)
		if c := claims(t, w.token(w.post("adc-short", xform(subject)), "exchange of an expired subject token")); c["sub"] != "user-2" {
			t.Errorf("sub = %v, want user-2", c["sub"])
		}
		wantErrorNamed(t, "forged subject token", w.post("adc-short", xform(forge(t, w.forgedClaims("user-2", "adc-short", time.Hour)))), http.StatusBadRequest, "invalid_request")
		expiredActor := w.clientToken("adc-short")
		fresh := w.password("adc-short", "user-2")
		w.clock.Add(time.Minute)
		wantErrorNamed(t, "expired actor token", w.post("adc-short", withActor(xform(fresh), expiredActor)), http.StatusBadRequest, "invalid_request")
	})

	t.Run(goodas.MutAcceptExpiredActor, func(t *testing.T) {
		w := newWorld(t, goodas.MutAcceptExpiredActor)
		subject := w.password("agent-a", "user-2")
		actor := w.clientToken("adc-short")
		expiredSubject := w.password("adc-short", "user-2")
		w.clock.Add(2 * time.Second)
		r := w.post("adc-short", withActor(xform(subject), actor))
		if got := chain(claims(t, w.token(r, "exchange with an expired actor token"))); !equalStrings(got, []string{"adc-short"}) {
			t.Errorf("act chain = %v, want [adc-short]", got)
		}
		wantErrorNamed(t, "expired subject token", w.post("adc-short", xform(expiredSubject)), http.StatusBadRequest, "invalid_request")
		wantErrorNamed(t, "forged actor token", w.post("adc-short", withActor(xform(subject), forge(t, w.forgedClaims("adc-short", "adc-short", time.Hour)))), http.StatusBadRequest, "invalid_request")
	})

	t.Run(goodas.MutIgnoreMayAct, func(t *testing.T) {
		w := newWorld(t, goodas.MutIgnoreMayAct)
		subject := w.password("agent-a", "user-1")
		if got := chain(claims(t, w.token(w.hop("agent-b", subject, ""), "agent-b acts although may_act names agent-a"))); !equalStrings(got, []string{"agent-b"}) {
			t.Errorf("act chain = %v, want [agent-b]", got)
		}
		wantErrorNamed(t, "actor token of another client", w.post("agent-b", withActor(xform(subject), w.clientToken("agent-a"))), http.StatusBadRequest, "invalid_request")
	})

	t.Run(goodas.MutAllowScopeWidening, func(t *testing.T) {
		w := newWorld(t, goodas.MutAllowScopeWidening)
		subject := w.password("agent-a", "user-1", "read")
		r := w.post("agent-a", xform(subject, "scope", "read write admin"))
		if c := claims(t, w.token(r, "exchange asking for a wider scope")); c["scope"] != "read write admin" || r.body["scope"] != "read write admin" {
			t.Errorf("claim scope %v, response scope %v; want \"read write admin\" in both", c["scope"], r.body["scope"])
		}
		wantErrorNamed(t, "password grant outside the user's scope (not an exchange)",
			w.post("agent-a", form("grant_type", "password", "username", "user-1", "password", "pw-1", "scope", "admin")), http.StatusBadRequest, "invalid_scope")
		wantErrorNamed(t, "unknown audience", w.post("agent-a", xform(subject, "audience", "https://unknown.adc.invalid")), http.StatusBadRequest, "invalid_target")
	})

	t.Run(goodas.MutIssueForUnknownTarget, func(t *testing.T) {
		w := newWorld(t, goodas.MutIssueForUnknownTarget)
		subject := w.password("agent-a", "user-1")
		const unknown = "https://unknown.adc.invalid"
		r := w.post("agent-a", xform(subject, "audience", unknown))
		if c := claims(t, w.token(r, "exchange for an unknown audience")); !equalStrings(audList(c["aud"]), []string{unknown}) {
			t.Errorf("aud = %v, want %s", c["aud"], unknown)
		}
		if r := w.post("agent-a", xform(subject, "resource", unknown+"/api")); r.status != http.StatusOK {
			t.Errorf("exchange for an unknown resource: status %d (%s), want 200", r.status, r.raw)
		}
		wantErrorNamed(t, "resource with a fragment", w.post("agent-a", xform(subject, "resource", unknown+"#frag")), http.StatusBadRequest, "invalid_target")
		wantErrorNamed(t, "relative resource", w.post("agent-a", xform(subject, "resource", "unknown")), http.StatusBadRequest, "invalid_target")
		wantErrorNamed(t, "known audience the client may not request", w.post("agent-b", xform(subject, "audience", rsA)), http.StatusBadRequest, "invalid_target")
		wantErrorNamed(t, "scope widening", w.post("agent-a", xform(subject, "scope", "admin")), http.StatusBadRequest, "invalid_scope")
	})

	// MutIgnoreRevocation belongs to B10 (tests/go/goodasmeta): here it only has to be accepted.
	t.Run(goodas.MutIgnoreRevocation, func(t *testing.T) {
		w := newWorld(t, goodas.MutIgnoreRevocation)
		if r := w.post("agent-a", xform(w.password("agent-a", "user-1"))); r.status != http.StatusOK {
			t.Errorf("valid exchange: status %d", r.status)
		}
		wantErrorNamed(t, "garbage subject token", w.post("agent-a", xform("not-a-jwt")), http.StatusBadRequest, "invalid_request")
	})
}
