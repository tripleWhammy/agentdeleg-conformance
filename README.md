# agentdeleg-conformance

`adc` is a command-line conformance suite for OAuth 2.0 Token Exchange (RFC 8693) with a focus on
delegation. It is for people who build or run an authorization server for AI agents and need to
know which delegation claims the server, and the resource servers behind it, really enforce.

Status: alpha. This is the first release (0.1.0): test ids, flags and report formats may still
change before 1.0.

## Authorised use only

This is a defensive testing tool. Run it only against servers that you run yourself or are
authorised to test. A conformance report about someone else's server is not permission to test it,
and findings about a third party are handled as described in [SECURITY.md](SECURITY.md).

## What is adc?

`adc` is a Go program that sends real token exchange requests to an authorization server and
reports, test by test, where the server departs from RFC 8693 (OAuth 2.0 Token Exchange), RFC 8707
(Resource Indicators) and RFC 7662 (Token Introspection). Its 30 tests are grouped in four profiles:
`core` (9 tests), `delegation` (8), `adversarial` (10) and `audit` (3). Each test has a level:
`MUST` and `SHOULD` come from the RFCs, and `POLICY` reports what the server chose where the RFCs
leave the choice to it. `adc catalog` prints the list:

```console
$ out/bin/adc catalog --format md
# Test catalogue

## core

| Id | Title | Level | Refs | Requires |
|---|---|---|---|---|
| CORE-01 | Valid exchange returns the required members | MUST | RFC8693#section-2.2.1 |  |
| CORE-02 | Missing subject_token rejected | MUST | RFC8693#section-2.1, RFC8693#section-2.2.2 |  |
...
```

The whole list is in [docs/test-catalog.md](docs/test-catalog.md).

## Install

Build it from a checkout with Go 1.22 or later:

```sh
git clone https://github.com/tripleWhammy/agentdeleg-conformance.git
cd agentdeleg-conformance
go build -o out/bin/ ./cmd/adc ./cmd/adc-fixture
```

`out/bin/adc` is the suite. `out/bin/adc-fixture` serves the bundled reference servers on
`127.0.0.1`, for trying the suite and for its own tests.

## Quick start

This runs all four profiles against the bundled reference fixtures on `127.0.0.1`. You need Go,
`jq` and `bash` 4 or later (macOS ships 3.2, which has no `coproc`; `brew install bash` gives a
current one). Run it from the repository root, in one `bash` shell:

```sh
go build -o out/bin/ ./cmd/adc ./cmd/adc-fixture
coproc FIXTURE { exec out/bin/adc-fixture --dir out/fixture; }
read -r ready <&"${FIXTURE[0]}"
export $(jq -r '.env | to_entries[] | "\(.key)=\(.value)"' <<<"$ready")
out/bin/adc run --target out/fixture/target.yaml --out out/quickstart
```

The reports are in `out/quickstart/`. The fixture's secrets are random for each start and are only
kept in your shell. Stop the fixture with `kill "$FIXTURE_PID"`.

For your own server, write a target file (see
[targets/examples/keycloak.yaml](targets/examples/keycloak.yaml)) and read
[docs/safety.md](docs/safety.md) first.

## What does a result look like?

Against the known-good fixture all 30 tests pass and `adc` exits 0; against a fixture whose
resource server honours a previous actor instead of the current one, `ADV-05` fails and `adc`
exits 1. The quick start above prints:

```console
adc: fixture-good: must_fail=0 should_fail=0 pass=30 report=0 skipped=0 error=0 -> out/quickstart
```

The same run against the `rs-uses-prior-actor` fixture (`out/bin/adc-fixture --variant
rs-uses-prior-actor`; `--list` names the other broken variants) prints:

```console
adc: fixture-rs-uses-prior-actor: must_fail=1 should_fail=0 pass=29 report=0 skipped=0 error=0 -> out/bad
```

and its `report.md` has this row:

| Id | Title | Level | Status | Observed |
|---|---|---|---|---|
| ADV-05 | Resource server considers only the current actor | MUST | fail | 200 current actor agent-a not refused |

Every run writes `results.json`, `report.md` and `report.html`. `adc matrix` puts the results of
several servers side by side.

## How does it compare with other tools?

We found no other open suite that sends live token exchanges to an authorization server and checks
the issued `act`, scope and audience; the tools below cover neighbouring ground, and for that
ground they are the better choice. This is from public pages read on 5 December 2026; the details
and links are in [docs/prior-art.md](docs/prior-art.md).

| Tool | Better choice for | What it does not do that `adc` does |
|---|---|---|
| [MCP conformance](https://github.com/modelcontextprotocol/conformance) | Testing MCP clients, including their authorization | The server-side authorization baseline proposed in its issue #116 deliberately covers no authorization-server scenarios and does not check `act` |
| [authgent](https://github.com/authgent/authgent) | Scanning MCP servers: metadata, PKCE and other checks, plus its own RFC 8693 server | None of its scanner checks sends a token exchange to a target or checks the issued `act` |
| [a2a-delegation PR #5](https://github.com/bkwalsh/a2a-delegation/pull/5) | Attack scenarios such as confused-deputy replay and over-deep chains | It runs against its own in-process token service and cannot be pointed at another server |
| [OpenID Foundation conformance suite](https://github.com/openid-certification/conformance-suite) | OpenID Connect, FAPI and CIBA certification | Its README lists no token exchange, and no delegation tests were found |
| [mcp-oauth-compliance](https://cdn.jsdelivr.net/npm/mcp-oauth-compliance@0.2.1/COMPLIANCE-TESTER.md) | Server metadata, client registration, PKCE and JWT validation | No token exchange |

If one of these projects ships live delegation checks, contributing there may be the better choice.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No `MUST` test failed |
| 1 | At least one `MUST` test failed |
| 2 | Usage, target file or output error |
| 3 | Safety refusal: no request was sent |
| 4 | No test could be judged: at least one `error`, and every result is `error` or `skipped` |

## Documentation

Documents live in [`docs/`](docs/):

- [Test catalogue](docs/test-catalog.md), generated by `adc catalog --format md`
- [Spec mapping](docs/spec-mapping.md): the RFC clause behind each test
- [Safety](docs/safety.md): who may be tested, the interlock, the caps and the proxy behaviour
- [Prior art](docs/prior-art.md): what existed before and why this suite was written

How to build, test and propose a change is in
[CONTRIBUTING.md](CONTRIBUTING.md), and notable changes are listed in
[CHANGELOG.md](CHANGELOG.md). Contributions follow the [code of conduct](CODE_OF_CONDUCT.md) and
the [AI policy](AI_POLICY.md). To cite the suite, use [CITATION.cff](CITATION.cff).

## Licence

Apache-2.0. The full text is in [LICENSE](LICENSE).
