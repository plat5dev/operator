# Config

This gateway's portable config file: `CONFIG_FILE` (default `operator.yml`, `/operator.yml` in the image). Keep `operator.yml` portable across environments — deployment-specific service URLs and secrets (`IDENTITY_URL`, `IDENTITY_INTERNAL_URL`, `PLAT5_AUDIT_URL`, `PLAT5_AUDIT_INTERNAL_URL`, `OPERATOR_AUDIT_URL`, `AUDIT_URL`, `CONTROL_PLANE_URL`, `AUTHORIZER_URL`, `AUTHORIZER_TIMEOUT`, `AUTHORIZER_TOKEN`, `IDP_CONFIG_FILE`, `OPERATOR_UPSTREAM_SIGNING_KEY`) live in environment variables ([`env.md`](env.md)). A missing or invalid file refuses boot.

## Format

In a standard portable deployment, `services` stays empty (`services: {}`) because core Plat5/operator services (`identity`, `audit`, `operator-audit`) are synthesized from environment variables and customer app services are discovered from `CONTROL_PLANE_URL`:

```yaml
# Portable operator.yml — no deployment URLs or secrets.
# Core services are wired from env (IDENTITY_URL / IDENTITY_INTERNAL_URL,
# PLAT5_AUDIT_URL / PLAT5_AUDIT_INTERNAL_URL, OPERATOR_AUDIT_URL / AUDIT_URL);
# customer app services and routes come from CONTROL_PLANE_URL (GET /internal/services).
services: {}
  # Optional per-service route overrides, timeout overrides, or operator-only services:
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

Unknown fields and multi-document YAML (`---`) refuse boot.

## Fields

### `services`

Optional map of service name (`^[a-z][a-z0-9-]{0,63}$`) to service overrides or operator-only services. When core service URL env vars are set (`IDENTITY_URL`, `PLAT5_AUDIT_URL`, `OPERATOR_AUDIT_URL` and their internal URL counterparts), those entries are synthesized or overridden automatically — `services: {}` is valid whenever at least one core service env var or `CONTROL_PLANE_URL` is configured:

| Field | Rule |
|-------|------|
| `url` | `http://` or `https://`, host and port, no path/query/credentials. Optional for core services wired by env vars or customer services discovered via `CONTROL_PLANE_URL` (`GET /internal/services`) |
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
