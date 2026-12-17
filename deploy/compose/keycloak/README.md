# Keycloak 26.7 target

A throwaway Keycloak on your own machine for `adc` to run against. It runs in development mode,
over plain HTTP, and listens on `127.0.0.1:8080` only. Do not expose it or reuse its settings.

You need Docker with the compose plugin, and Go. Run every command from the repository root, in
one shell.

## Environment variables

Nothing here holds a password or a secret. Export these five before you start the stack; any
value will do, for example a random one:

```sh
export KC_BOOTSTRAP_ADMIN_USERNAME=admin
export KC_BOOTSTRAP_ADMIN_PASSWORD="$(openssl rand -hex 16)"
export ADC_AGENT_A_SECRET="$(openssl rand -hex 16)"
export ADC_AGENT_B_SECRET="$(openssl rand -hex 16)"
export ADC_USER_1_PASSWORD="$(openssl rand -hex 16)"
```

Keycloak puts the last three into the `adc` realm when it imports `realm-adc.json`.

## Start

```sh
docker compose -f deploy/compose/keycloak/compose.yaml up -d --wait
```

## Run

```sh
go run ./cmd/adc run --target targets/examples/keycloak.yaml
```

The reports are written to `out/keycloak-local/`.

The same run as a test, which also fails if it takes more than 10 minutes or any result is
`error`:

```sh
go test -race -tags=keycloak ./deploy/...
```

## Tear down

```sh
docker compose -f deploy/compose/keycloak/compose.yaml down -v
```

Use the shell that still has the variables: compose reads the file again. A new start imports the
realm again, so new values are fine.

## Why most delegation tests show `skipped`

Keycloak 26.7 standard token exchange (V2) takes no `actor_token`, and does not support the
`resource` parameter yet
([token exchange guide](https://www.keycloak.org/26.7/securing-apps/token-exchange)). The target
file says so (`actor_token: false`, `resource_param: false`), and a test whose requirement is not
met is `skipped`, not `fail`:

| Missing | Skipped |
|---|---|
| `actor_token` | CORE-04, DEL-01, DEL-03 to DEL-08, ADV-05, ADV-07, ADV-10, AUD-02, AUD-03 |
| `resource_param` | CORE-08 |
| `short_lived_client` (this realm has no such client) | ADV-11 |

## What this realm cannot show

- `may_act: true` records that the experimental delegation feature is enabled. That feature adds
  `may_act` only after a user consents in a browser, so the password grant `adc` uses gets none.
  The one test that needs it (DEL-06) also needs `actor_token`.
- `read` and `write` are default client scopes, so that `user-1`'s tokens carry `read write`.
  A password grant asking for `read` alone therefore still gets `write`, and ADV-08 on this realm
  says nothing about whether Keycloak widens a narrower token.
- The stack starts no resource server. The two `localhost:900x` clients exist so that their URLs
  are valid `audience` values; the only test that calls a resource server (ADV-05) is skipped.
