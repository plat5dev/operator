# Environment

Every variable each binary reads. Unset means the default; a blank value counts as unset.

## Gateway

`cmd/operator/`, image `ghcr.io/plat5dev/operator`.

| Variable | Default | |
|----------|---------|--|
| `PORT` | `5004` | API listener |
| `INTERNAL_PORT` | `8004` | `/health/live`, `/health/ready`, `/metrics`, `POST /reload` (must differ from `PORT`) |
| `LOG_LEVEL` | `info` | Structured JSON log threshold (`debug`, `info`, `warn`/`warning`, `error`). Invalid fails boot |
| `CONFIG_FILE` | `operator.yml` (`/operator.yml` in the image) | Portable operator config ([`reference/config.md`](config.md)) |
| `CONTROL_PLANE_URL` | | Plat5 control-plane internal URL (e.g. `http://control-plane:5003`) for `GET /internal/services` discovery. When set, `/health/ready` waits for the initial snapshot |
| `IDENTITY_URL` | | Plat5 identity public base URL (e.g. `http://identity:3000`). Synthesizes or overrides `services.identity.url` |
| `IDENTITY_INTERNAL_URL` | | Plat5 identity internal base URL (e.g. `http://identity:3001`) for `GET /internal/routes` self-discovery |
| `PLAT5_AUDIT_URL` | | Plat5 `audit` public base URL (e.g. `http://audit:3002`). Synthesizes or overrides `services.audit.url` |
| `PLAT5_AUDIT_INTERNAL_URL` | | Plat5 `audit` internal base URL (e.g. `http://audit:3003`) for `GET /internal/routes` self-discovery |
| `OPERATOR_AUDIT_URL` | | `operator-audit` public base URL (e.g. `http://operator-audit:5005`). Synthesizes or overrides `services.operator-audit.url` |
| `AUDIT_MODE` | `sync` | `sync` (required intent-before-forward) or `off`. Any other value refuses boot |
| `AUDIT_URL` | | Required unless `AUDIT_MODE=off`. `operator-audit`'s internal base URL (e.g. `http://operator-audit:8005`), also sets `services.operator-audit.internal_url` for `GET /internal/routes` |
| `AUTHORIZER_MODE` | | Optional override for `authorizer.mode` (`authzen` or `disabled`) |
| `AUTHORIZER_URL` | | Base URL of OpenID AuthZEN 1.0 PDP. Required when `authorizer.mode` is `authzen` |
| `AUTHORIZER_TIMEOUT` | `2s` | Positive duration per AuthZEN request |
| `AUTHORIZER_TOKEN` | | Optional token sent as `Authorization: <AUTHORIZER_AUTH_SCHEME> <value>` to the AuthZEN PDP |
| `AUTHORIZER_AUTH_SCHEME` | `Bearer` | Authorization scheme prefix for `AUTHORIZER_TOKEN` (any valid RFC 7235 auth-scheme token, e.g. `Bearer` or `basic`) |
| `IDP_CONFIG_FILE` | | Path to multi-issuer YAML/JSON config (`issuers:` list matching `idp_auth.json`). Mutually exclusive with single-issuer `AUTH_*` env vars |
| `AUTH_ISSUER`, `AUTH_ALLOWED_AUDIENCES` | | Required when `IDP_CONFIG_FILE` is unset. Wildcard `*` audience is forbidden ([`reference/idp.md`](idp.md)) |
| `AUTH_JWKS_URI` | | Optional explicit JWKS URL for single-issuer mode (discovered via OIDC/RFC 8414 when omitted) |
| `AUTH_OPERATOR_ID_CLAIM` | `sub` | Operator subject claim for single-issuer mode |
| `AUTH_OPERATOR_EMAIL_CLAIM` | `email` | Operator email claim for single-issuer mode (`off` disables) |
| `AUTH_OPERATOR_TRUST_EMAIL_CLAIM` | `false` | Optional boolean (`true`/`false`) for trusting unverified email claims in single-issuer mode |
| `AUTH_OPERATOR_ALLOWED_TYP` | | Optional comma-separated JWT `typ` header allowlist for single-issuer mode |
| `JWKS_MAX_STALE_TTL` | `24h` | Maximum age of cached JWKS keys while an IdP is unreachable before verification fails closed (**503**) |
| `TRUSTED_PROXIES` | empty | Comma-separated IPs/CIDRs whose `X-Forwarded-For` (client IP), `X-Forwarded-Proto` (HSTS), and inbound W3C `traceparent` headers are trusted. Untrusted peers have forwarded and trace headers stripped ([client IP](gateway.md#client-ip)) |
| `CORS_ALLOWED_ORIGINS` | empty | Comma-separated `scheme://host[:port]`. No wildcard ([CORS](gateway.md#cors)) |
| `UPSTREAM_TIMEOUT` | `30s` | Default duration until an upstream's response headers. Exceeded → **502** |
| `OPERATOR_UPSTREAM_SIGNING_KEY` | | Optional 32-byte Ed25519 seed encoded as base64url without padding for per-plane `X-Plat5-Signature` v2 (`plane=operator`; keep distinct from customer gateway's `UPSTREAM_SIGNING_KEY`) ([`reference/headers.md`](headers.md#upstream-signing-v2)) |
| `OPERATOR_UPSTREAM_SIGNING_KEY_ID` | | Optional `kid` (`1–64` of `[A-Za-z0-9._-]`) for `X-Plat5-Signature` v2 (cannot be set without `OPERATOR_UPSTREAM_SIGNING_KEY`; defaults to first 16 hex chars of SHA-256 of the public key) |

## operator-audit

`cmd/operator-audit/`, image `ghcr.io/plat5dev/operator-audit`. Commands `migrate`, `serve`, `prune`, and `healthcheck` ([`internals/audit-storage.md`](../internals/audit-storage.md)).

| Variable | Default | |
|----------|---------|--|
| `PORT` | `5005` | Public listener: `GET /operator-audit-events` (`?node_id=` matches both `nodes` and `created_id`) |
| `INTERNAL_PORT` | `8005` | `/health/*`, `/metrics`, `/internal/routes`, `/internal/events` (writes and export feed) |
| `LOG_LEVEL` | `info` | Structured JSON log threshold (`debug`, `info`, `warn`/`warning`, `error`). Invalid fails boot |
| `DATABASE_URL` | | Required. The owner role for `migrate` and `prune`, the writer for `serve` |
| `WRITER_ROLE` | | Required by `migrate`. The role it grants the writer's rights |
| `AUDIT_PENDING_TIMEOUT` | `15m` | Duration (`>= 1s`) after which `pending` events are counted as stale by `operator_audit_stale_pending` |
| `OPERATOR_SIGNING_PUBLIC_KEYS` | | Optional comma-separated `<kid>=<base64url_pubkey>` (or bare `<base64url_pubkey>`) operator-plane public keys verified on public `:5005` routes (`plane=operator`). When verifying on shared Plat5 upstream services, configure alongside customer keys (`UPSTREAM_SIGNING_PUBLIC_KEYS`) |
| `UPSTREAM_SIGNING_AUTHORITIES` | | Optional comma-separated list of expected HTTP `Host` authorities (e.g. `operator-audit:5005`) accepted by `X-Plat5-Signature` v2 verification |
| `REQUIRE_UPSTREAM_SIGNATURE` | `false` | `true` requires `OPERATOR_SIGNING_PUBLIC_KEYS` and rejects missing or invalid signatures on `:5005` with **401**; when `false` with keys configured (staged rollout), any present `X-Plat5-Signature` header is still verified while unsigned requests are allowed |

## Tests

| Variable | Default | |
|----------|---------|--|
| `TEST_DATABASE_URL` | | Postgres superuser DSN for Go integration tests (`go test ./...`). Required when `CI=true` |
| `OPERATOR_AUDIT_TEST_DATABASE_URL` | | Operator-audit-specific test DSN; takes precedence over `TEST_DATABASE_URL` |

Both binaries support standard Plat5 OpenTelemetry env vars (`OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_TRACES_SAMPLER_RATIO`, `OTEL_METRIC_EXPORT_INTERVAL`, `OTEL_SDK_DISABLED`).
