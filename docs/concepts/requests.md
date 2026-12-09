# Requests

How this gateway processes a request: credentials, evaluation order, service routing, route templates, node resolution, acting as a member, reason headers, AuthZEN authorization, and forwarding. See [reference](../README.md#reference) for exact shapes: [config](../reference/config.md), [headers](../reference/headers.md), [gateway](../reference/gateway.md).

## Credential

`Authorization: Bearer <jwt>` from the operator IdP, for a configured audience ([`reference/idp.md`](../reference/idp.md)). Nothing else: no cookies, no API keys.

## How a request is decided

Every request, in order:

1. **Preflight.** An `OPTIONS` preflight from an allowed origin is answered here. Never forwarded, never audited.
2. **Authenticate.** A missing or invalid token → **401** (not audited). Operator IdP keys never fetched → **503** (not audited).
3. **Route checks.** `POST /access/routes` runs batch AuthZEN checks for a console UI and returns without auditing or forwarding ([`reference/gateway.md`](../reference/gateway.md#route-checks)).
4. **Parse and match.** Validate the path and parse `/services/{service}/{upstream_path…}`. Look up `{service}` in the merged service registry (`operator.yml` + self-described `/internal/routes` manifests + optional control-plane `/internal/services` catalog). Match `(method, upstream_path)` against that service's route templates (default-closed: unlisted paths return **404** unless `allow_unlisted_routes: true` is opted in for that service). Parse `X-Plat5-As-Member` and `X-Plat5-Operator-Reason`. Nothing is answered yet.
5. **Resolve.** On a matched route template with `node`: fetch the node's chain from identity, and when acting as a member, check that the member is active in the chain's root. Nothing is answered yet.
6. **Audit intent**, when audit is on → **503** if it can't be written ([`concepts/audit.md`](audit.md#delivery)).
7. **Answer what can't be forwarded.**
   - A path this gateway could read differently from the service → **400**.
   - Path not under `/services/{service}/{path…}`, `{service}` unknown, or route unlisted (when `allow_unlisted_routes` is `false`) → **404**.
   - An invalid, repeated, or unscoped `X-Plat5-As-Member` header, or an invalid/repeated `X-Plat5-Operator-Reason` header → **400**.
   - The route node not found → **404**.
   - The member not active in the node's tree → **400**.
   - Identity unreachable → **503**.
8. **Authorize.** When `authorizer.mode` is `authzen` (default), call the external OpenID AuthZEN 1.0 PDP live (no cache):
   - `decision: false` → **403** `FORBIDDEN` (with optional `details.reason` from PDP `context.reason`, also recorded on the audit outcome as `details.policy_reason`).
   - PDP timeout, error, or invalid response → **503** `SERVICE_UNAVAILABLE` (fail closed).
   When `authorizer.mode` is `disabled`, every authenticated request that reached step 8 is permitted.
9. **Forward**, stripping `/services/{service}` from the path and setting the headers below.
10. **Outcome**, in the background, when audit is on.

Authentication runs first so unauthenticated callers learn nothing about configured services. With audit on, every request past authentication (except `POST /access/routes`) produces an event—including **400**, **403**, **404**, and **503**—with its intent written before the gateway responds.

## Service routing and route templates

Requests address an upstream service explicitly:

```
GET /services/identity/nodes/01jbx9q3…
GET /services/api/projects/01jbx9q3…/tasks
GET /services/operator-audit/operator-audit-events
```

The gateway strips `/services/{service}` and forwards `/{upstream_path…}` unchanged (with the original query string) to that service's `url`.

For a known service, the gateway checks its route templates in priority order:

1. Explicit `routes:` overrides in `operator.yml`
2. Self-description manifest fetched from `GET {internal_url}/internal/routes` (`identity`, `audit`, `operator-audit`, and any internal user service exposing `/internal/routes`)
3. Customer app routes discovered from Plat5's control plane (`GET {CONTROL_PLANE_URL}/internal/services`)

- **Matched template:** gives the normalized `route`, extracted `params`, optional `node` param for chain resolution, and optional `plat5_permissions` (from control plane).
- **Unlisted path on a known service:** rejected with **404** by default (preventing unscoped audit and AuthZEN blind spots). Only when a service explicitly opts into `allow_unlisted_routes: true` in `operator.yml` is an unlisted path forwarded unscoped (`route: null`, `path: "/…"`, `nodes: []`, no `X-Plat5-<Kind>-Id` headers) and authorized via `service`, `method`, and `path`.

## The route node

When a matched route template names `node`, the gateway fetches the node and its ancestors (root first) from identity to build the chain:

- **Sent as Plat5 sends it.** The service gets `X-Plat5-<Kind>-Id` for each node in the chain ([`reference/headers.md`](../reference/headers.md)).
- **Recorded.** The chain is stored as the audit event's `nodes`, so the operator log can be queried for a node and everything below it.
- **Sent to AuthZEN.** The leaf node becomes `resource` (`{ type: kind, id }`) with `root_id`, `<kind>_id`, and `nodes` in `resource.properties`.
- **Not found** → **404** `NOT_FOUND`. Deleted and purged nodes still resolve; their chain is forwarded as usual, and the service enforces its own state rules.

## Acting as a member

A service that records authors needs `X-Plat5-Member-Id` (Plat5 `docs/guides/write-a-service.md`). An operator supplies one by sending `X-Plat5-As-Member: <member_id>`, and only that way.

```
POST /services/identity/nodes/01jbx9q3…/children/project
X-Plat5-As-Member: 01jbyb0d…
X-Plat5-Operator-Reason: ZD-4821
→ POST /nodes/01jbx9q3…/children/project
  X-Plat5-Organization-Id: 01jbx9q3…
  X-Plat5-Member-Id: 01jbyb0d…
  X-Plat5-Operator-Id: 00u1abc
```

- **Requires a resolved node.** Sending `X-Plat5-As-Member` on a request with no `node` (unscoped route or unlisted path), or sending an empty, malformed, or repeated value, is **400** `INVALID_REQUEST`.
- **The member must be active in the node's tree.** Identity's member lookup in the chain's root must answer `status: active`. Anything else is **400**.
- **Authorized by AuthZEN.** Whether an operator may act as a member on a given route (and whether a reason is required) is decided by the AuthZEN PDP (`action.properties.acting_as` and `action.properties.acting_as_type` are set).
- **The service is told the member.** `X-Plat5-As-Member` is stripped; the service gets `X-Plat5-Member-Id`.
- **Access is the operator's, never the member's.** The member's bindings are never read or applied.
- **Both are recorded.** The operator audit log has the operator as `actor` and the member as `acting_as`.

## Operator reason

Clients may send `X-Plat5-Operator-Reason` (for example, a support ticket or incident id like `ZD-4821` or `INC-412`, visible UTF-8, trimmed, at most 256 characters, single header). It is:

- recorded on the operator audit event (`reason`, filterable with `?reason=…`),
- passed to AuthZEN (`action.properties.reason`) so policies can require a reason (or specific ticket format) for writes, impersonation, or sensitive reads, and
- stripped before forwarding to services.

## Forwarding

The upstream path (with `/services/{service}` stripped), query string, and body are forwarded unchanged; the body isn't read.

This gateway rejects paths it could interpret differently from the upstream service—dot segments (`.`, `..`), empty segments (`//`), backslashes, and encoded `/` or `\` in a segment—with **400**.

Before forwarding, the gateway strips `Authorization`, `Cookie`, `X-API-Key`, and every incoming `X-Plat5-*` header, then injects its own. Clients cannot spoof a node, member, or operator, and services never see an operator's credential or reason header.

Upstream status codes and bodies pass through unchanged. If an upstream is unreachable, times out, or fails mid-response, the gateway returns **502**.

## Request id and tracing

This gateway always generates a fresh server-side request id for every request (client-supplied `X-Request-ID` is ignored). The id is sent upstream, to identity, and to AuthZEN, returned on every response, and used as the audit event's key. Inbound W3C `traceparent` is extracted **only** when the direct TCP peer is in `TRUSTED_PROXIES`; raw client `Traceparent`/`Tracestate`/`Baggage` headers are always stripped before the gateway injects its own active trace context upstream.

## Lists

Services never filter responses by operator, and this gateway never filters response bodies. Which customers an operator may see is decided per request by the AuthZEN authorizer.

## Errors

Errors use the Plat5 envelope (Plat5 `docs/reference/standards.md`): clients branch on `code` and HTTP status, and `message` is safe to display. See [`reference/gateway.md`](../reference/gateway.md#errors) for every error case.
