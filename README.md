# Operator

Headless gateway for Plat5 operators. Operators authenticate with a dedicated operator IdP and call private service APIs at `/services/{service}/{upstream_path…}` by node ID.

Unlike Plat5's customer gateway (which resolves slugs and passes the caller's member ID), the operator gateway verifies an operator JWT, resolves any route node's chain in Plat5 identity, logs intent to the operator audit log, evaluates live OpenID AuthZEN 1.0 authorization (unless `authorizer.mode: disabled`), strips `/services/{service}`, and forwards the upstream path with the node chain and `X-Plat5-Operator-Id`. On node-scoped routes, an operator can act as a member (`X-Plat5-As-Member: <member_id>`) and attach a ticket or incident reference (`X-Plat5-Operator-Reason`). Every action and reason is recorded by `operator-audit` (also in this repo) in the operator plane's Postgres.

Plat5 never depends on the operator plane. This repo depends on `github.com/plat5dev/plat5/pkg/config/...` only for canonical wire contracts (`IDP_CONFIG_FILE`, `GET /internal/services`), never calls Plat5's customer gateway, and optionally polls Plat5's control-plane catalog (`GET /internal/services`) and service self-description manifests (`GET /internal/routes`) for automatic discovery. It serves no UI; consoles are separate clients.

Contract: [`docs/`](docs/README.md). How to work here: [`AGENTS.md`](AGENTS.md). Run it: [`compose/`](compose/README.md).

In a Plat5 project, `plat5 start` runs the operator stack locally as the CLI's operator module: this gateway on `:5410` (from `operator.yml`), `operator-audit`, an operator IdP on `:5411`, and the operator console on `:5412`, all on Plat5's network. To run it standalone:

```bash
# With Plat5's compose running (compose/README.md)
cd compose
docker compose up --build
```

The gateway serves its API on `:5004` (`:5410` in dev Compose) and health/metrics on `:8004`. `operator-audit` listens on `:5005` (exposed at `/services/operator-audit/operator-audit-events`) and `:8005` (health, metrics, and gateway writes). `operator.yml` configures core Plat5 services (`identity`, `audit`, `operator-audit`), optional `control_plane` discovery, `authorizer`, and `policy_claims`. Images: `ghcr.io/plat5dev/operator` and `ghcr.io/plat5dev/operator-audit` on `v*` tags.

## Layout

| Path | Purpose |
|------|---------|
| `docs/` | Contract. Read this before adding code |
| `cmd/operator/` | Gateway binary and config |
| `cmd/operator-audit/` | Audit service binary: `migrate` and `serve` |
| `internal/auth/` | Operator JWT validation and `policy_claims` extraction |
| `internal/authorizer/` | OpenID AuthZEN 1.0 client (single and batch evaluation) |
| `internal/routes/` | `operator.yml` config, control-plane feed poller, built-in core templates, `/services/{service}` registry |
| `internal/identity/` | Plat5 identity client: node chains and member checks |
| `internal/gateway/` | Request order, `/access/routes`, `TRUSTED_PROXIES`, forwarding, signing, request log |
| `internal/audit/` | The gateway's audit writes: intent before forward, outcome after |
| `internal/events/` | operator-audit's store, write API, and read route |
| `internal/db/` | operator-audit's Postgres: migrations, owner and writer roles |
| `internal/metrics/` | Prometheus text format for `/metrics` |
| `internal/httpx/` | Shared HTTP transport, request ids, status/recorder helpers |
| `internal/apierr/` | Plat5 error envelope |
| `compose/` | Dev and prod compose |

## Tests

Store and role tests require Postgres and skip when no database URL is set. Each test creates its own database and roles, then drops them.

```bash
TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable go test ./...
```

(`OPERATOR_AUDIT_TEST_DATABASE_URL` takes precedence over `TEST_DATABASE_URL` when set. The URL must be a superuser.)

## License

MIT — see [LICENSE](LICENSE).
