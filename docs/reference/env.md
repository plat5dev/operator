# Environment

Every variable each binary reads. Unset means the default; a blank value counts as unset.

## Gateway

`cmd/operator/`, image `ghcr.io/plat5dev/operator`.

| Variable | Default | |
|----------|---------|--|
| `PORT` | `5004` | API listener |
| `INTERNAL_PORT` | `8004` | `/health/live`, `/health/ready`, `/metrics`, `POST /reload` |
| `CONFIG_FILE` | `operator.yml` (`/operator.yml` in the image) | Portable operator config ([`reference/config.md`](config.md)) |
| `CONTROL_PLANE_URL` | | Plat5 control-plane internal URL (e.g. `http://control-plane:5003`) for `GET /internal/services` discovery. When set, `/health/ready` waits for the initial snapshot |
| `IDENTITY_URL` | | Plat5 identity public base URL (e.g. `http://identity:3000`). Overrides `services.identity.url` |
| `IDENTITY_INTERNAL_URL` | | Optional Plat5 identity internal base URL (e.g. `http://identity:3001`) for `GET /internal/routes` |
| `PLAT5_AUDIT_URL` / `PLAT5_AUDIT_INTERNAL_URL` | | Optional env overrides for Plat5 `audit` public URL and internal `/internal/routes` URL |
| `AUTHORIZER_MODE` | | Optional override for `authorizer.mode` (`authzen` or `disabled`) |
| `AUTHORIZER_URL` | | Base URL of OpenID AuthZEN 1.0 PDP. Required when `authorizer.mode` is `authzen` |
| `AUTHORIZER_TIMEOUT` | `2s` | Positive duration per AuthZEN request |
| `AUTHORIZER_TOKEN` | | Optional bearer token sent as `Authorization: Bearer <value>` to the AuthZEN PDP |
| `IDP_CONFIG_FILE` | | Path to multi-issuer YAML/JSON config (`issuers:` list matching `idp_auth.json`). Mutually exclusive with single-issuer `AUTH_*` env vars |
| `AUTH_ISSUER`, `AUTH_ALLOWED_AUDIENCES` | | Required when `IDP_CONFIG_FILE` is unset. Wildcard `*` audience is forbidden ([`reference/idp.md`](idp.md)) |
| `AUTH_JWKS_URI` | | Optional explicit JWKS URL for single-issuer mode (discovered via OIDC/RFC 8414 when omitted) |
| `AUTH_OPERATOR_ID_CLAIM` | `sub` | Operator subject claim for single-issuer mode |
| `AUTH_OPERATOR_EMAIL_CLAIM` | `email` | Operator email claim for single-issuer mode |
| `TRUSTED_PROXIES` | empty | Comma-separated IPs/CIDRs trusted for `X-Forwarded-For` ([client IP](gateway.md#client-ip)) |
| `CORS_ALLOWED_ORIGINS` | empty | Comma-separated `scheme://host[:port]`. No wildcard ([CORS](gateway.md#cors)) |
| `UPSTREAM_TIMEOUT` | `30s` | Default duration until an upstream's response headers. Exceeded → **502** |
| `AUDIT_MODE` | `sync` | `sync` (required intent-before-forward) or `off`. Any other value refuses boot |
| `AUDIT_URL` | | Required unless `AUDIT_MODE=off`. `operator-audit`'s internal base URL (e.g. `http://operator-audit:8005`, also used to fetch `GET /internal/routes`) |
| `UPSTREAM_SIGNING_KEY` | | Optional 32-byte Ed25519 seed encoded as base64url without padding ([`reference/headers.md`](headers.md#to-services)) |
| `UPSTREAM_SIGNING_KEY_ID` | | Optional `kid` (`1–64` of `[A-Za-z0-9._-]`) for `X-Plat5-Signature` |

## operator-audit

`cmd/operator-audit/`, image `ghcr.io/plat5dev/operator-audit`. Commands `migrate`, `serve`, and `prune` ([`internals/audit-storage.md`](../internals/audit-storage.md)).

| Variable | Default | |
|----------|---------|--|
| `PORT` | `5005` | Public listener: `GET /operator-audit-events` (`?node_id=` matches both `nodes` and `created_id`) |
| `INTERNAL_PORT` | `8005` | `/health/*`, `/metrics`, `/internal/routes`, `/internal/events` (writes and export feed) |
| `DATABASE_URL` | | Required. The owner role for `migrate` and `prune`, the writer for `serve` |
| `WRITER_ROLE` | | Required by `migrate`. The role it grants the writer's rights |

Both binaries support standard Plat5 OpenTelemetry env vars (`OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_TRACES_SAMPLER_RATIO`, `OTEL_METRIC_EXPORT_INTERVAL`, `OTEL_SDK_DISABLED`).
