# Spec mapping

What each test rests on, and where each functional requirement of build spec 05 went. The generated
list of tests, with titles and the capabilities each one needs, is in
[test-catalog.md](test-catalog.md).

A test at level `MUST` or `SHOULD` rests on a sentence that says so. `POLICY` means the RFC leaves
the behaviour to the authorization server, and `DRAFT` means only a draft backs it. Neither of
those two can fail a target: it is reported.

## Tests

Sections are of [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) (token exchange),
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) (resource indicators) and
[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) (token introspection) unless another source is
named.

| Id | Level | Clause it rests on | Spec 05 |
|---|---|---|---|
| CORE-01 | MUST | RFC 8693 §2.2.1: `access_token`, `issued_token_type` and `token_type` are REQUIRED | FR-1 |
| CORE-02 | MUST | RFC 8693 §2.1 (`subject_token` REQUIRED), §2.2.2 (error code MUST be `invalid_request`) | FR-1 |
| CORE-03 | MUST | RFC 8693 §2.1, §2.2.2 | FR-1 |
| CORE-04 | MUST | RFC 8693 §2.1 (`actor_token_type` REQUIRED when `actor_token` is present), §2.2.2 | FR-1 |
| CORE-05 | POLICY | RFC 8693 §2.1 ("MUST NOT be included otherwise" binds the client) | FR-1 |
| CORE-06 | MUST | RFC 8693 §2.2.1 (`scope` is REQUIRED when it differs from the request) | FR-1 |
| CORE-07 | SHOULD | RFC 8693 §2.2.2 (`invalid_target` SHOULD be used) | FR-1 |
| CORE-08 | SHOULD | RFC 8707 §2 (`resource` MUST be an absolute URI without a fragment), §2.1 (rejection should use `invalid_target`) | FR-1 |
| CORE-09 | SHOULD | RFC 8707 §2 (SHOULD audience-restrict); [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) §2.3 | FR-1 |
| DEL-01 | POLICY | RFC 8693 §4.1; composite tokens are at the server's discretion (§1.1) | FR-2 |
| DEL-02 | POLICY | RFC 8693 §1.1 (impersonation and delegation) | FR-2 |
| DEL-03 | POLICY | RFC 8693 §4.1 (nesting) | FR-2 |
| DEL-04 | MUST | RFC 8693 §4.1 (definition of the `act` claim) | FR-2 |
| DEL-05 | POLICY | RFC 8693 §4.1 | FR-2 |
| DEL-06 | POLICY | RFC 8693 §4.4 (`may_act` can be used by the server; no MUST) | FR-2 |
| DEL-07 | MUST | RFC 8693 §2.2.2 (an actor token invalid for any reason: MUST be `invalid_request`) | FR-2 |
| DEL-08 | MUST | RFC 8693 §2.2.2 | FR-2 |
| ADV-05 | MUST | RFC 8693 §4.1 (MUST only consider the current actor) | FR-4 |
| ADV-06 | POLICY | RFC 8693 §4.1; spec 05 FR-2 | FR-2 |
| ADV-07 | POLICY | RFC 8693 §2.1, §4.4 | FR-4 |
| ADV-08 | POLICY | Not addressed by RFC 8693 beyond server discretion (§1.1) | FR-1, FR-4 |
| ADV-09 | POLICY | RFC 8693 §2.2.2; RFC 8707 §2 | FR-1, FR-4 |
| ADV-10 | DRAFT | Spec 05 FR-2 and FR-4; chain rules of [draft-mcguinness-oauth-actor-profile](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-actor-profile/) (`draft:actor-profile`) | FR-2, FR-4 |
| ADV-11 | MUST | RFC 8693 §2.2.2 (a subject token invalid for any reason) | FR-4 |
| ADV-12 | MUST | RFC 8693 §2.2.2 | FR-4 |
| ADV-13 | POLICY | RFC 8707 §2; [MCP security best practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices), "Confused Deputy Problem" | FR-4 |
| ADV-14 | POLICY | Spec 05 FR-4 (resource exhaustion, capped) | FR-4 |
| AUD-01 | POLICY | RFC 7662 §2.2 (`active` REQUIRED; the other members OPTIONAL) | FR-5 |
| AUD-02 | POLICY | RFC 7662 §2.2 defines no `act` member; exposing it is an extension | FR-5 |
| AUD-03 | POLICY | Spec 05 FR-5 | FR-5 |

ADV-01 to ADV-04, the resource-server baseline, are not in this repository (see FR-3 below).

## Functional requirements of spec 05

| Requirement | Subject | Where it is implemented | Not covered here |
|---|---|---|---|
| FR-1 | `core`: RFC 8693 basics | `profiles/core`; scope and target widening in ADV-08 and ADV-09 (`profiles/adversarial`) | No test is aimed at `requested_token_type` or `unauthorized_client` |
| FR-2 | `delegation`: `act`, `may_act`, actor tokens | `profiles/delegation`; ADV-06 and ADV-10 in `profiles/adversarial` | |
| FR-3 | `mcp-rs`: MCP resource-server rules | Not in this repository: the resource-server baseline goes upstream to MCP conformance ([#116](https://github.com/modelcontextprotocol/conformance/issues/116)) | PKCE is left to that work; the Dynamic Client Registration check is dropped |
| FR-4 | `adversarial` cases | `profiles/adversarial`; caps in `internal/safety` | DPoP binding (v1.1); no test here for JWT algorithm confusion or `kid` header injection at a resource server |
| FR-5 | `audit`: can the chain be reconstructed | `profiles/audit`, reported at level `POLICY` and not as SHOULD | |
| FR-6 | Target file | `internal/config`; profiles are chosen with `adc run --profile` | Secrets come from environment variables only, not from a separate file |
| FR-7 | Instrumented sinks | `fixtures/echosink`, called downstream by `fixtures/goodrs` | The echo MCP server; no catalogue test asserts on the sink's records |
| FR-8 | Local targets | `deploy/compose/keycloak`, `targets/examples/keycloak.yaml` | Gateway targets (v1.1) and SaaS targets |
| FR-9 | Safety interlock | `internal/safety`, applied by `adc run` (`internal/cli`); see [safety.md](safety.md) | |
| FR-10 | Reports with redaction | `internal/report`, `schema/results-v1.json` | |
| FR-11 | Reference fixtures and mutation self-test | `fixtures/goodas`, `fixtures/goodrs`, `fixtures/bad`, `cmd/adc-fixture`; self-test in `tests/go/selftest` | DEL-04, CORE-08 and CORE-09 have no known-bad variant |

## Corrections to spec 05

Three behaviours that spec 05 states as requirements are not backed by a MUST in the RFCs, so they
are `POLICY` here.

| Test | Spec 05 says | What the sources say |
|---|---|---|
| ADV-08 | FR-1: issued scopes are a subset of the subject token's scopes | RFC 8693 does not address widening relative to the subject token; composite tokens are "at the discretion of the authorization server" (§1.1). [Keycloak 26.7](https://www.keycloak.org/26.7/securing-apps/token-exchange) documents scope "upscoping" |
| DEL-06 | FR-2: `may_act` is enforced when present | RFC 8693 §4.4: `may_act` "can be used by the authorization server"; no MUST was found |
| AUD-02 | FR-5: introspection responses expose `act` | RFC 7662 defines `active`, `scope`, `client_id`, `username`, `token_type`, `exp`, `iat`, `nbf`, `sub`, `aud`, `iss` and `jti`, and no `act` |
