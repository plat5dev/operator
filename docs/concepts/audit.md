# Audit

The operator audit log records every authenticated request through this gateway (except `POST /access/routes`): which operator called which service and path, on which nodes, as which member, with what reason, from where, and how it ended. The **operator-audit** service in this repo stores those events and serves them back through the gateway.

Plat5 keeps a separate audit log per tree (for a customer's own members) and per user (for user routes). The operator log lives in its own store: operator requests are never written to a tree's log, even when acting as a member, and customers cannot read it.

## The model

One event represents one request, not one change. A service may attach what changed ([details](#what-a-service-adds)), and nothing else.

| Piece | Says | Owner |
|-------|------|-------|
| Actor | The operator, from the token | This gateway (authentication) |
| Acting as | The member the operator acted as, and its type (`user` or `service_account`) | This gateway (`X-Plat5-As-Member`, checked against identity) |
| Reason | Ticket or incident reference | This gateway (`X-Plat5-Operator-Reason`) |
| Nodes | The route node's chain, root first | This gateway (identity) |
| Action | Service, method, matched route template + params (or raw upstream path) | This gateway (routing) |
| Origin | Client IP (honoring `TRUSTED_PROXIES`), user agent | This gateway |
| Outcome | How the request ended | This gateway |
| Details | What changed (on `responded`) or `policy_reason` (on AuthZEN `rejected`) | Service `X-Plat5-Audit-Details` or AuthZEN PDP `context.reason` |
| Created | The id a create produced | The service, on `X-Plat5-Audit-Created` |
| Store and read API | | `operator-audit` |

This gateway is the only writer. Services receive the operator id and, when acting as one, the member id ([requests](requests.md#acting-as-a-member)), while this log remains the authoritative record of who did what. Details flow from the service back to this gateway, never the reverse.

Audit is either on (`AUDIT_MODE=sync`, default) or off (`AUDIT_MODE=off`) deployment-wide, with no per-route or per-operator mix.

| | Audit on (`AUDIT_MODE=sync`, default) | Audit off (`AUDIT_MODE=off`) |
|---|---|---|
| `AUDIT_URL` | Required to boot | Ignored |
| `operator-audit` | Runs | Not run |
| Authenticated request | Intent written before it's answered or forwarded. **503** if it can't be | Answered or forwarded with no event |
| `X-Plat5-Audit-*` | Read, stored, stripped | Stripped |

When disabled, the gateway logs `audit: off` at warn level on startup. Enabling audit later does not backfill past requests.

## Which requests

With audit on, every authenticated request (except `POST /access/routes`) is recorded regardless of HTTP method. No service route can opt out—reads are recorded because operator access to customer data is what this log exists to track.

| Gateway result | Event |
|----------------|-------|
| `OPTIONS` preflight | None. Answered before authentication |
| **401** | None. No trusted actor. Logged and counted by `operator_unauthenticated_total` |
| **503**, operator IdP keys never fetched | None. Token can't be judged |
| `POST /access/routes` | None. Advisory UI check; never forwards |
| **503**, intent not written | None, or `rejected` if the intent landed unseen ([delivery](#delivery)) |
| **400** unacceptable path, **404** unknown service, non-`/services/` path, or unlisted route (when `allow_unlisted_routes` is `false`, the default) | `rejected`. `route` is `null`, `path` is set |
| **404** route node not found | `rejected`. `service` and `route` are set, `nodes` is `[]` |
| **400** invalid or unscoped `X-Plat5-As-Member`, member not active, or invalid `X-Plat5-Operator-Reason` | `rejected` |
| **403** AuthZEN denied | `rejected`. `status: 403`; `details: { "policy_reason": "…" }` when PDP returned `context.reason` |
| **503** identity or authorizer unreachable | `rejected` |
| Forwarded | `responded` or `no_response` |

The intent is written after routing and node resolution, before any post-authentication response or authorizer call ([request order](requests.md#how-a-request-is-decided)).

## Delivery

Requests that proceed to AuthZEN or upstream forwarding use two writes; immediate pre-forward rejections use a single finalized write. All writes are keyed by `request_id`.

**Immediate pre-forward rejections.** When the gateway rejects a request before AuthZEN or forwarding (malformed path, unknown service, invalid headers, node not found, inactive member, or identity unavailable), it writes a single finalized `rejected` event synchronously via `PUT /internal/events/{request_id}` before answering, with no follow-up `PATCH`.

**Intent.** For requests that proceed to AuthZEN and upstream forwarding, the gateway writes an intent before calling AuthZEN or forwarding, and the client waits on it. The intent carries every event field except the outcome fields. Each attempt times out at 500ms, with up to 3 attempts within 1s. If all attempts fail, the gateway answers **503** without calling the service, then sends a `rejected` / `503` outcome in the background in case the intent landed unseen.

**Outcome.** Written after the response, AuthZEN denial, or failure on a pending intent. The client does not wait on it: the gateway queues outcomes in process and retries with backoff for about five minutes. Because the queue is bounded, an outcome that overflows or exhausts retries is dropped, logged, and counted. On shutdown, the gateway stops accepting requests and flushes queued outcomes for up to 10 seconds.

Both writes are idempotent. Retrying an intent never creates a duplicate event, and an outcome applies once (`pending` → final); later outcomes for the same request are ignored.

**The guarantee:** no request reaches its service unless its intent is recorded. If the gateway crashes or drops an outcome, the event stays `pending`. Pending is never treated as success, and stale pending events are counted ([metrics](../reference/gateway.md#metrics)).

**The cost:** one internal round trip on every authenticated request before answering or forwarding.

Audit is not part of this gateway's `/health/ready`. While `operator-audit` is down with audit on, every authenticated request returns **503**.

## What a service adds

Upstream services can attach two response headers defined by Plat5 (Plat5 `docs/concepts/audit.md`). This gateway reads them the same way Plat5's gateway does without importing Plat5 code.

| Header | Becomes | Rule |
|--------|---------|------|
| `X-Plat5-Audit-Details` | `details` | One JSON object, visible ASCII only, at most 4096 bytes. Only on `responded`. Stored as sent; this gateway never reads inside it |
| `X-Plat5-Audit-Created` | `created_id` | One id: visible ASCII, one path segment, at most 128 bytes. Only on `responded` |

Invalid values are recorded as `null` with a warning. Every `X-Plat5-Audit-*` header is stripped from responses on every route (audit on or off) and from requests before forwarding upstream. `X-Plat5-Audit-Nodes` and `X-Plat5-Audit-Member` are dropped.

Service headers cannot create an event or alter its outcome, status, actor, nodes, reason, or member.

## Reading

`GET /services/operator-audit/operator-audit-events` hits `operator-audit`'s public port through this gateway like any other service, so every read is itself audited. Events return newest first and can be filtered by actor, member acted as, reason, node (matching `nodes` or `created_id` at or below the node), service, route, params, outcome, request id, created id, and time. See [`reference/api/operator-audit.md`](../reference/api/operator-audit.md) for shapes and filters.

Read access to the operator audit log is controlled by the AuthZEN authorizer (or open to any authenticated operator when `authorizer.mode: disabled`).

## Export and retention

- **Export.** `operator-audit` exposes a pull cursor feed (`GET /internal/events`) on its `INTERNAL_PORT` returning finalized events in strictly monotonic commit order (`seq`) for external WORM archival and SIEM shipping ([`reference/api/operator-audit.md`](../reference/api/operator-audit.md#export)).
- **Retention.** `operator-audit serve` runs as the non-deleting `Writer` role and cannot delete or truncate events. After archival, run `operator-audit prune --before YYYY-MM` (or `--older-than <N>m`) from a scheduled job under the schema `Owner` role to drop expired whole monthly partitions ([`internals/audit-storage.md`](../internals/audit-storage.md#pruning)).

## Not here

- Request or response bodies, query strings, the token, or claims other than the actor fields, in an event
- 401s or `POST /access/routes` checks in the log
- Audit on for some routes or operators and off for others
- A client-chosen request id as an event's key
- Operator events in a Plat5 tree's log, or Plat5's audit service or database as this log's store
- This log shown to customers
- This gateway reading inside details, or a service header creating, moving, or changing the outcome of an event
- Changing an event after its outcome, or deleting individual events through an API
- Turning `pending` into anything else after the fact
- Built-in SIEM, S3, or webhook push connectors
