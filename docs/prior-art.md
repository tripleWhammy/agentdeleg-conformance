# Prior art

What existed when this suite was specified, from public pages opened on 5 December 2026. Anything
not confirmed from an opened page is marked **(unverified)**. Projects change: check the links.

## Suites and implementations

| What | Covers | Does not cover |
|---|---|---|
| MCP conformance, issue [#116](https://github.com/modelcontextprotocol/conformance/issues/116) | An open request for a server-side authorization baseline: a protected server rejects a malformed header, a garbage bearer token, an unsigned JWT, `alg: "none"` and a self-signed JWT. The project already has client authorization scenarios ([README](https://github.com/modelcontextprotocol/conformance)) | No linked pull request. The requirement sets "deliberately cover no authorization-server scenarios". No check of `act` |
| [authgent](https://github.com/authgent/authgent) (Apache-2.0) | A scanner with check ids from `MCP-PRM-001` to `MCP-PASSTHROUGH-001`, some reading metadata and some probing live; its own server implements RFC 8693 with nested `act` | None of its scanner checks sends a token exchange to a target or checks the issued `act` (the earlier design note had left this point **(unverified)**). Whether it accepts outside checks, and how actively it is maintained: **(unverified)** |
| [a2a-delegation PR #5](https://github.com/bkwalsh/a2a-delegation/pull/5) | An attack suite of eight scenarios, among them confused-deputy replay, stolen-token re-exchange, scope escalation and an over-deep chain | It runs against its own in-process token service only; it cannot be pointed at another server |
| [aps-conformance-suite](https://github.com/Agent-Authority-Conformance/aps-conformance-suite) (Apache-2.0) | Byte-level vectors for the Agent Passport System | A different protocol: no OAuth token exchange |
| [OpenID Foundation conformance suite](https://github.com/openid-certification/conformance-suite) | OpenID Connect, FAPI, CIBA and eKYC test plans, among others | Its README lists no token exchange, and no delegation tests were found |
| [Keycloak 26.7](https://www.keycloak.org/26.7/securing-apps/token-exchange) | An implementation, not a suite, and the first external target: standard token exchange (V2), with `audience` filtering and optional scopes added through `scope` ("upscoping") | V2 takes no `actor_token`; delegation is experimental; `resource` is "Not supported yet" |
| `@grantex/conformance` | A search snippet says it tests the Grantex protocol **(unverified)**; its npm page could not be read (HTTP 403) | Not known to test arbitrary servers |
| [mcp-oauth-compliance](https://cdn.jsdelivr.net/npm/mcp-oauth-compliance@0.2.1/COMPLIANCE-TESTER.md) | Server metadata, client registration, PKCE and JWT validation | No token exchange and no passthrough check; its `resource` and `aud` checks are optional |

A [repository search](https://github.com/search?q=rfc8693+conformance&type=repositories) for
"rfc8693 conformance" returned an offline decision-table project, which sends no token requests.

## The gap

No open suite was found that sends live token exchanges to an authorization server and checks the
issued `act`, scope and audience. RFC 8693 leaves much of that behaviour to server policy, which is
why most authorization-server results here are reports and not failures. The Internet-Draft
[draft-mw-spice-actor-chain-03](https://www.ietf.org/archive/id/draft-mw-spice-actor-chain-03.html)
(an individual draft, expired 19 September 2026) says that RFC 8693 does not define how a
delegation path is preserved and validated across successive exchanges.

## Decision on ADC-E0-1: authgent is partial, not equivalent

The closest overlap is authgent.
The decision is that it is **partial, not equivalent**:

- it overlaps the metadata and PKCE checks, which belong to the resource-server side;
- its checks read metadata or probe heuristically, and none sends a live token exchange to a target
  and checks the issued `act`;
- its RFC 8693 support is in its own server, not in its scanner.

So the work is split. The resource-server baseline goes upstream to MCP conformance through #116,
and the authorization-server side is this suite. authgent's server could later serve as a second
known-good fixture; whether its licence fit and activity allow that is **(unverified)**.

If authgent or another project ships live delegation checks, contributing there is the better
choice than maintaining a duplicate.
