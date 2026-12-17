# Spec mapping

What each test rests on. The generated list of tests, with titles and the capabilities each one
needs, is in [test-catalog.md](test-catalog.md).

A test at level `MUST` or `SHOULD` rests on a sentence that says so. `POLICY` means the RFC leaves
the behaviour to the authorization server, and `DRAFT` means only a draft backs it. Neither of
those two can fail a target: it is reported.

## Tests

Sections are of [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) (token exchange),
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) (resource indicators) and
[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) (token introspection) unless another source is
named.

| Id | Level | Clause it rests on |
|---|---|---|
| CORE-01 | MUST | RFC 8693 §2.2.1: `access_token`, `issued_token_type` and `token_type` are REQUIRED |
| CORE-02 | MUST | RFC 8693 §2.1 (`subject_token` REQUIRED), §2.2.2 (error code MUST be `invalid_request`) |
| CORE-03 | MUST | RFC 8693 §2.1, §2.2.2 |
| CORE-04 | MUST | RFC 8693 §2.1 (`actor_token_type` REQUIRED when `actor_token` is present), §2.2.2 |
| CORE-05 | POLICY | RFC 8693 §2.1 ("MUST NOT be included otherwise" binds the client) |
| CORE-06 | MUST | RFC 8693 §2.2.1 (`scope` is REQUIRED when it differs from the request) |
| CORE-07 | SHOULD | RFC 8693 §2.2.2 (`invalid_target` SHOULD be used) |
| CORE-08 | SHOULD | RFC 8707 §2 (`resource` MUST be an absolute URI without a fragment), §2.1 (rejection should use `invalid_target`) |
| CORE-09 | SHOULD | RFC 8707 §2 (SHOULD audience-restrict); [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) §2.3 |
| DEL-01 | POLICY | RFC 8693 §4.1; composite tokens are at the server's discretion (§1.1) |
| DEL-02 | POLICY | RFC 8693 §1.1 (impersonation and delegation) |
| DEL-03 | POLICY | RFC 8693 §4.1 (nesting) |
| DEL-04 | MUST | RFC 8693 §4.1 (definition of the `act` claim) |
| DEL-05 | POLICY | RFC 8693 §4.1 |
| DEL-06 | POLICY | RFC 8693 §4.4 (`may_act` can be used by the server; no MUST) |
| DEL-07 | MUST | RFC 8693 §2.2.2 (an actor token invalid for any reason: MUST be `invalid_request`) |
| DEL-08 | MUST | RFC 8693 §2.2.2 |
| ADV-05 | MUST | RFC 8693 §4.1 (MUST only consider the current actor) |
| ADV-06 | POLICY | RFC 8693 §4.1 |
| ADV-07 | POLICY | RFC 8693 §2.1, §4.4 |
| ADV-08 | POLICY | Not addressed by RFC 8693 beyond server discretion (§1.1) |
| ADV-09 | POLICY | RFC 8693 §2.2.2; RFC 8707 §2 |
| ADV-10 | DRAFT | Chain rules of [draft-mcguinness-oauth-actor-profile](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-actor-profile/) (`draft:actor-profile`) |
| ADV-11 | MUST | RFC 8693 §2.2.2 (a subject token invalid for any reason) |
| ADV-12 | MUST | RFC 8693 §2.2.2 |
| ADV-13 | POLICY | RFC 8707 §2; [MCP security best practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices), "Confused Deputy Problem" |
| ADV-14 | POLICY | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) §15.5.14 (a server may refuse content that is too large; no MUST) |
| AUD-01 | POLICY | RFC 7662 §2.2 (`active` REQUIRED; the other members OPTIONAL) |
| AUD-02 | POLICY | RFC 7662 §2.2 defines no `act` member; exposing it is an extension |
| AUD-03 | POLICY | RFC 8693 §4.1 (`act`); [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) §2.2 (`sub`, `client_id`, `jti` and `exp`, for servers that follow that profile) |

ADV-01 to ADV-04, the resource-server baseline, are not in this repository: that work goes
upstream to MCP conformance ([#116](https://github.com/modelcontextprotocol/conformance/issues/116)).

## Three behaviours that look like rules

It is easy to expect a server to do these, but no MUST in the RFCs says so. They are `POLICY` here:
the tests report what the server does.

| Test | Behaviour | What the sources say |
|---|---|---|
| ADV-08 | Issued scopes stay within the subject token's scopes | RFC 8693 does not address widening relative to the subject token; composite tokens are "at the discretion of the authorization server" (§1.1). [Keycloak 26.7](https://www.keycloak.org/26.7/securing-apps/token-exchange) documents scope "upscoping" |
| DEL-06 | `may_act` is enforced when present | RFC 8693 §4.4: `may_act` "can be used by the authorization server"; no MUST was found |
| AUD-02 | Introspection responses expose `act` | RFC 7662 defines `active`, `scope`, `client_id`, `username`, `token_type`, `exp`, `iat`, `nbf`, `sub`, `aud`, `iss` and `jti`, and no `act` |
