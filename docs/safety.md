# Safety

`adc` is a defensive testing tool. It sends real requests to real servers, so this page says what
it may be pointed at, what stops it, and what it does not protect you from.

## Who may be tested

Only servers that you run yourself, or that you are authorised to test. Being able to reach a
server is not permission, and neither is a conformance report about it. A run changes state on the
target: it requests tokens, and some tests revoke a token the run obtained or send a request of the
largest allowed size. Use test clients and a test user made for this purpose.

## The interlock

Before the first request, every host named in the target file (the authorization server's issuer
and endpoints, and the resource server URLs) is checked. Each host name is resolved, and an IP
address written in the file is judged as it is.

- A host proceeds when every one of its addresses is loopback (`127.0.0.0/8`, `::1`) or private
  (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`; RFC 4193: `fc00::/7`).
- Anything else, including link-local, carrier-grade NAT and unspecified addresses, and a host that
  does not resolve, needs the host name in the target file's `authorized_targets` list (exact name,
  any case, no port, no wildcard) or the `--i-am-authorized` flag on `adc run`.
- Otherwise `adc` stops with exit code 3 and sends no request.

`authorized_targets` and `--i-am-authorized` are your statement that you are authorised to test
those hosts. `adc` cannot verify it. When the flag is what lets a run proceed, `adc` says so on
standard error and names the hosts.

`results.json` records why the run was allowed, in `authorised_by`:

| `authorised_by` | Meaning |
|---|---|
| `loopback` | Every address of every host is loopback |
| `private` | Every address is loopback or private, and at least one is private |
| `authorized_targets` | Every host that is not local is listed in `authorized_targets` |
| `flag` | At least one host that is neither local nor listed was allowed by `--i-am-authorized` |

## Caps on every run

| Cap | Value |
|---|---|
| Request body | At most 64 KiB; a larger one is not sent |
| `act` chain | The suite builds or asks for a depth of 16 at most |
| Requests | At most 200 requests per profile, retries included |
| Rate | At most one request a second when any host of the target is not local |
| Response body | At most 1 MiB is read; a larger one makes the test an `error` |
| Time | 10 seconds per attempt |

A request that fails at the network layer, or is answered with 429 or 503, is tried once more and
no further. Tests run one after another.

## What the suite never does

- It carries no exploit payloads. The negative tests send protocol requests that are malformed,
  misdirected or over-reaching: a missing parameter, an expired or revoked token, a token signed
  with a key the server has no reason to trust, a target the client may not reach, one large
  request.
- It sends no request to a target that failed the interlock.
- It does not contact anyone, file a report, publish a result or disclose a finding. It writes
  files on your machine.
- It does not take secrets from the target file: the file holds environment variable names, and a
  literal secret in it is an error.

## Redaction of reports

`results.json`, `report.md` and `report.html` are redacted before they are written. JWT signatures
are stripped, so that header and payload stay readable. The client secrets and passwords of the
run, the values of token, secret and password parameters that are not JWTs, and `Bearer` and
`Basic` credentials are replaced by `sha256:` and the first 12 hex characters of their hash. Every
write is checked again, and a file that still holds a known secret or a signed JWT is not written.

Redaction is not anonymisation. Claims inside a JWT (subjects, client ids, audiences) and the
target's URLs stay readable, and a secret the suite does not know about, echoed by a server in a
form it does not recognise, can survive. Read a report before you share it.

## Known limit: DNS rebinding

The interlock resolves a host name once, and the HTTP client resolves it again when it connects.
The two answers can differ, for example when whoever controls the name changes it in between. A
name that passed as local could then lead somewhere else. This version does not pin the checked
address. If you do not control a name's DNS, put the IP address in the target file.

## Findings about someone else's server

A finding about a third party's server goes through that project's `SECURITY.md`, or its published
disclosure process, before anything is published, including results files, reports and comparison
matrices. See also this repository's [SECURITY.md](../SECURITY.md).

## Proxies

`adc` honours the proxy environment like any Go program. It uses `HTTPS_PROXY` (or `https_proxy`)
for `https://` URLs and `HTTP_PROXY` (or `http_proxy`) for `http://` URLs. Hosts listed in
`NO_PROXY` (or `no_proxy`) skip the proxy. `ALL_PROXY` is not read. Requests to `localhost` and
to loopback addresses written as IP literals (`127.0.0.1`, `::1`) never go through a proxy.
Requests to private addresses and to host names do go through it, unless `NO_PROXY` lists them.

The interlock does not check the proxy. It checks the hosts named in the target file, and it
never resolves, classifies or records the proxy's address. So a target on a private address
runs without `--i-am-authorized` even when its traffic leaves through a proxy on a public
address, and `results.json` does not say that a proxy was used. A refused run sends no request,
so the proxy sees nothing.

What the proxy can see depends on the target's scheme:

- **`http://` target**, which the interlock allows for a private host: the proxy receives every
  request and every response in clear text. That includes the client credentials (the
  `Authorization` header or the `client_secret` form field), the test user's password, the
  subject and actor tokens sent in each exchange, and every token the server issues. Redacting
  the report does not change this, because the redaction applies to the files `adc` writes and
  not to traffic on the wire.
- **`https://` target**: the proxy sees the host and port of each `CONNECT`, plus the timing and
  size of the traffic. It does not see the content, unless it terminates TLS with a certificate
  that the machine running `adc` trusts.

Unless you mean to send the traffic through a proxy, run `adc` with no proxy variables set, or
list every host of the target in `NO_PROXY`:

```sh
env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy adc run --target target.yaml
```

If you do use a proxy, it should be one you control. Treat its logs as containing secrets, and
reach the target over `https://`.
