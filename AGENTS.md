# Operator: agent contract

Headless gateway for operators: a second front door onto the private service APIs a Plat5 deployment runs, plus `operator-audit` for the operator audit log.

## Cross-repo boundary
- One-way dependency on `github.com/plat5dev/plat5/pkg/config/...` is permitted strictly for canonical wire contract types and parsers (`IDP_CONFIG_FILE`, `GET /internal/services`).
- Keep all runtime packages (`auth`, `gateway`, `routes`, `audit`, `events`, `db`, `telemetry`, `metrics`, `signing`) local inside `operator/internal/`.
- Postgres tests accept `OPERATOR_AUDIT_TEST_DATABASE_URL` or fall back to `TEST_DATABASE_URL` (and fail fast without skipping when `CI=true`).

## Where truth lives

- **Contracts:** `docs/concepts/` and `docs/reference/`.
- **Internals:** `docs/internals/audit-storage.md`.
- **Index:** [`docs/README.md`](docs/README.md).

## Working here

1. Read `docs/concepts/model.md` and the relevant concept/reference doc before editing.
2. Don't implement past the contract. Propose doc changes first for any principle or item under `Not in the operator plane` in `docs/concepts/model.md`.
3. Describe the current contract, not past shapes or migrations.
4. Don't commit unless asked.
