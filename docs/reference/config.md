# Config

This gateway's portable config file: `CONFIG_FILE` (default `operator.yml`, `/operator.yml` in the image). Deployment-specific URLs and secrets (`CONTROL_PLANE_URL`, `AUTHORIZER_URL`, `AUTHORIZER_TIMEOUT`, `AUTHORIZER_TOKEN`, `IDP_CONFIG_FILE`) live in environment variables ([`env.md`](env.md)). A missing or invalid file refuses boot.

## Format

```yaml
# Service registry. Core services self-describe via GET /internal/routes on internal_url;
# customer app services and routes are discovered from Plat5 control-plane (GET /internal/services).
services:
  identity:
    url: http://identity:3000
    internal_url: http://identity:3001
  audit:
    url: http://audit:3002
    internal_url: http://audit:3003
  operator-audit:
    url: http://operator-audit:5005
    internal_url: http://operator-audit:8005
  # Optional override or internal-only service:
  # api:
  #   routes:
  #     - path: /projects/{project_id}/force-rebuild
  #       node: project_id
  #       methods: [POST]
  # legacy:
  #   url: http://legacy:4000
  #   allow_unlisted_routes: true   # explicit opt-in; default is closed (404)

# Authorization (OpenID AuthZEN 1.0 PDP). Default mode is `authzen`.
# URL, timeout, and bearer token come strictly from env (AUTHORIZER_URL, AUTHORIZER_TIMEOUT, AUTHORIZER_TOKEN).
authorizer:
  mode: authzen                       # authzen (default) | disabled

# Logical JWT claim keys forwarded to AuthZEN as subject.properties.claims
# (each issuer in IDP_CONFIG_FILE can map logical names to provider-specific keys such as Auth0 URIs or Cognito keys).
policy_claims: [groups, roles, amr]
```

Unknown fields refuse boot.

## Fields

### `services`

Map of service name (`^[a-z][a-z0-9-]{0,63}$`) to service settings:

| Field | Rule |
|-------|------|
| `url` | `http://` or `https://`, host and port, no path/query/credentials. Required unless `CONTROL_PLANE_URL` is configured (in which case `url` is inherited from `GET /internal/services` if present) |
| `internal_url` | Optional `http://` or `https://` base URL whose `GET /internal/routes` returns the service's route self-description manifest |
| `timeout` | Optional positive duration overriding `UPSTREAM_TIMEOUT` for this service |
| `allow_unlisted_routes` | Boolean, default **`false`**. When `false`, any path not declared in `routes`, `GET /internal/routes`, or `GET /internal/services` returns **404** (default-closed). Set `true` only to opt into unscoped passthrough |
| `routes` | Optional override list of route templates (takes highest precedence over `/internal/routes` manifests and `GET /internal/services`) |

### Route discovery priority

1. Explicit `services.<name>.routes` in `operator.yml`
2. Self-description manifest from `GET {internal_url}/internal/routes` (`identity`, `audit`, `operator-audit`, and any internal user service exposing `/internal/routes`)
3. Structured catalog from Plat5 `control-plane` (`GET {CONTROL_PLANE_URL}/internal/services`)

When `CONTROL_PLANE_URL` is configured, `GET /health/ready` waits for both JWKS readiness and the initial control-plane snapshot.

### `authorizer`

| Field | Rule |
|-------|------|
| `mode` | `authzen` (default) or `disabled`. Overridden by `AUTHORIZER_MODE` env var when set |

When `mode` is `authzen`, `AUTHORIZER_URL` is required via environment variable (along with optional `AUTHORIZER_TIMEOUT` and `AUTHORIZER_TOKEN`).

### `policy_claims` (optional)

List of logical claim keys (matching `^[\x21-\x7e]{1,256}$`, up to 32) extracted from verified operator JWTs (exact top-level key lookup first, falling back to dot-traversal) and forwarded to AuthZEN under `subject.properties.claims`.

## Reloading

`CONFIG_FILE` can be reloaded without restarting via `POST /reload` on `INTERNAL_PORT` or `SIGHUP`. If invalid, the reload is refused (**422** on `POST /reload`) and the previous config stays active.
