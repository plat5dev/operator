# Audit storage

Implementation details for `operator-audit`. The public contract lives in [audit](../concepts/audit.md) and the [operator-audit API](../reference/api/operator-audit.md).

## Storage

The log lives in the operator plane's own Postgres, never Plat5's. Other operator-plane services may share the instance later, each in its own schema with its own roles.

`audit_events` lives in schema `audit`, partitioned monthly on `occurred_at` and unique on `(request_id, occurred_at)`. Like Plat5's audit service, it stores the chain twice: `nodes` as sent, and `node_ids` (`text[]`) with a GIN index for node-subtree reads. Additional indexes back the operator, member-acted-as, reason, and params filters. Check constraints enforce that `root_id` matches the chain's head, that either `route` or raw `path` is set (never both), and that `service` is present whenever `route` is set (optional when `path` is set for unlisted paths on a known service). Partitions are maintained from last month through two months ahead, checked at boot and hourly; an intent outside that window creates its month on demand.

`finalized_seq` and `finalized_xid` (`pg_current_xact_id()`) are recorded in `audit.audit_export_index` when an event transitions from `pending` to its final outcome (or on single-write finalized `PUT`), giving `GET /internal/events` opaque commit-visibility cursors (`<timeline_id>:<xid8>:<seq>`). `audit.audit_export_state` tracks the retention pruning watermark (`pruned_through`, `pruned_xid`, `pruned_seq`).

The table is append-only except for the single `pending` → final transition (which also inserts the export index row). A trigger enforces this: updates may only transition a pending event to its final outcome, and deletes are rejected. No API updates or deletes events. Dropping expired monthly partitions via `operator-audit prune` runs under the schema `Owner` role, records the pruning watermark, prunes matching `audit_export_index` rows, detaches partitions `CONCURRENTLY`, and drops them without firing row delete triggers.

## Roles

| Role | Can | Used by |
|------|-----|---------|
| Owner | Owns schema `audit`. Runs migrations, owns `ensure_partition`, and drops expired monthly partitions | `operator-audit migrate`, `operator-audit prune` |
| Writer | `SELECT`, `INSERT`, column-limited `UPDATE` on `audit_events`, `USAGE`/`SELECT` on `export_seq`, and `EXECUTE` on `ensure_partition`. Nothing else: no `DELETE`, `TRUNCATE`, DDL, or ownership | `operator-audit serve` |

The deployment creates both login roles. `migrate` grants the role named by `WRITER_ROLE` only the writer's privileges. `serve` refuses to boot if its role owns schema `audit` or can delete from or truncate `audit_events`.

The partition function is `SECURITY DEFINER`, owned by the owner role, so the writer can add a month without DDL rights.

The trigger blocks the writer role, not the owner or a superuser—neither of which is used at runtime.

## Pruning

`operator-audit prune` runs as the schema owner and drops whole monthly partitions of `audit.audit_events` strictly older than the cutoff:

```bash
operator-audit prune --before 2026-01 --dry-run
operator-audit prune --older-than 12m
```

Specify exactly one of `--before YYYY-MM` or `--older-than <N>m`. Cutoffs past the current UTC month are refused so live or future partitions cannot be dropped.

## Runtime

| | |
|--|--|
| Binary | `operator-audit`, from `cmd/operator-audit/` |
| Image | `ghcr.io/plat5dev/operator-audit` on `v*` tags |
| Commands | `operator-audit migrate`, `operator-audit serve`, `operator-audit prune` |
| Public port | `5005` (`GET /operator-audit-events`) |
| Internal port | `8005` (`/health/live`, `/health/ready`, `/metrics`, `/internal/events`) |
| Database | `DATABASE_URL`, schema `audit` |

Environment: [`reference/env.md`](../reference/env.md#operator-audit). `/health/ready` fails closed with **503** `unhealthy` when Postgres is unreachable.
