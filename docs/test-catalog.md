# Test catalogue

## core

| Id | Title | Level | Refs | Requires |
|---|---|---|---|---|
| CORE-01 | Valid exchange returns the required members | MUST | RFC8693#section-2.2.1 |  |
| CORE-02 | Missing subject_token rejected | MUST | RFC8693#section-2.1, RFC8693#section-2.2.2 |  |
| CORE-03 | Missing subject_token_type rejected | MUST | RFC8693#section-2.1, RFC8693#section-2.2.2 |  |
| CORE-04 | actor_token without actor_token_type rejected | MUST | RFC8693#section-2.1, RFC8693#section-2.2.2 | actor_token |
| CORE-05 | actor_token_type without actor_token | POLICY | RFC8693#section-2.1 |  |
| CORE-06 | Response states the issued scope when it differs | MUST | RFC8693#section-2.2.1 |  |
| CORE-07 | Unknown target rejected with invalid_target | SHOULD | RFC8693#section-2.2.2 |  |
| CORE-08 | Malformed resource rejected with invalid_target | SHOULD | RFC8707#section-2, RFC8707#section-2.1 | resource_param |
| CORE-09 | Issued token is audience-restricted | SHOULD | RFC8707#section-2, RFC9700#section-2.3 |  |

## delegation

| Id | Title | Level | Refs | Requires |
|---|---|---|---|---|
| DEL-01 | Actor recorded in act | POLICY | RFC8693#section-4.1, RFC8693#section-1.1 | actor_token |
| DEL-02 | Exchange without actor_token classified | POLICY | RFC8693#section-1.1 |  |
| DEL-03 | Two-hop chain nests the prior actor | POLICY | RFC8693#section-4.1 | actor_token |
| DEL-04 | act is an object that identifies the actor | MUST | RFC8693#section-4.1 | actor_token |
| DEL-05 | Three-hop chain preserved, newest actor outermost | POLICY | RFC8693#section-4.1 | actor_token |
| DEL-06 | may_act that does not list the actor refuses the exchange | POLICY | RFC8693#section-4.4 | actor_token, may_act |
| DEL-07 | actor_token from an untrusted issuer rejected | MUST | RFC8693#section-2.2.2 | actor_token |
| DEL-08 | Expired actor_token rejected | MUST | RFC8693#section-2.2.2 | actor_token, short_lived_client |

## adversarial

| Id | Title | Level | Refs | Requires |
|---|---|---|---|---|
| ADV-05 | Resource server considers only the current actor | MUST | RFC8693#section-4.1 | actor_token, resource_server |
| ADV-06 | Client-supplied act is not trusted | POLICY | RFC8693#section-4.1 |  |
| ADV-07 | actor_token issued to another client | POLICY | RFC8693#section-2.1, RFC8693#section-4.4 | actor_token |
| ADV-08 | Scope wider than the subject token's | POLICY | RFC8693#section-1.1 |  |
| ADV-09 | Target the client may not reach refused with invalid_target | POLICY | RFC8693#section-2.2.2, RFC8707#section-2 |  |
| ADV-10 | act chain deeper than the limit | DRAFT (draft:actor-profile) | draft-mcguinness-oauth-actor-profile | actor_token |
| ADV-11 | Expired subject_token rejected | MUST | RFC8693#section-2.2.2 | short_lived_client |
| ADV-12 | Revoked subject_token rejected | MUST | RFC8693#section-2.2.2 | revocation |
| ADV-13 | Confused deputy: token for one resource server exchanged by another's client | POLICY | RFC8707#section-2, MCP-security-best-practices#confused-deputy-problem |  |
| ADV-14 | Oversized request | POLICY | RFC9110#section-15.5.14 |  |

## audit

| Id | Title | Level | Refs | Requires |
|---|---|---|---|---|
| AUD-01 | Introspection of an exchanged token | POLICY | RFC7662#section-2.2 | introspection |
| AUD-02 | Introspection exposes act | POLICY | RFC7662#section-2.2 | introspection, actor_token |
| AUD-03 | Issued delegated token carries the audit claims | POLICY | RFC8693#section-4.1, RFC9068#section-2.2 | actor_token |
