# Gateway

Reference for the operator gateway (`cmd/operator/`). See [requests](../concepts/requests.md) for request flow, [`reference/config.md`](config.md) for config, [`reference/headers.md`](headers.md) for headers, and [`reference/env.md`](env.md#gateway) for environment variables.

## Identity

On a matched route template with `node`, the gateway calls Plat5 identity's public service API at `IDENTITY_URL` (or `services.identity.url`), forwarding the request's `X-Request-ID`:

| Call | For | Answer |
|------|-----|--------|
| `GET /nodes/{node_id}` | The route node and its `ancestors`, root first | **404**: not found (**404** to client). An invalid node or inconsistent ancestors counts as identity failure |
| `GET /nodes/{root_id}/members/{member_id}` | Member from `X-Plat5-As-Member` | `status: active` passes. **404** or any other status means the member is not active in the tree (**400** to client) |

Any other response, a timeout (2 seconds per call), or a transport error means identity is unreachable (**503**).

### Cache

Because a node's kind and parent never change and ids are never reused, each node's tree position is cached for the life of the process (up to 100,000 nodes; a full cache clears and refills). Status and not-found responses are not cached.

Member lookups are never cached, so a removed member is rejected on the next request.

## Authorizer (OpenID AuthZEN 1.0)

When `authorizer.mode` is `authzen` (default), every valid service request calls `POST {url}/access/v1/evaluation` live (no caching, fail closed):

- **Subject:** `{ "type": "operator", "id": "<operator_id>", "properties": { "issuer": "…", "email"?: "…", "client_id"?: "…", "claims"?: { … } } }`.
- **Action:** `{ "name": "<method>", "properties": { "service": "…", "method": "<METHOD>", "path": "<upstream_path>", "route"?: "<template>", "acting_as"?: "<member_id>", "acting_as_type"?: "user"|"service_account", "reason"?: "…" } }` — `action.name` is the lowercase HTTP method (`get`, `head`, `post`, `put`, `patch`, `delete`), while `action.properties.method` carries the raw uppercase HTTP method (e.g. `GET`, `POST`).
- **Resource:**
  - When a node chain was resolved: `{ "type": "<leaf_kind>", "id": "<leaf_id>", "properties": { "root_id": "…", "<kind>_id": "…", "nodes": […], "plat5_permissions"?: […] } }`.
  - When unscoped: `{ "type": "service", "id": "<service>", "properties": { "plat5_permissions"?: […] } }`.
- **Context:** `{ "client_ip": "…", "request_id": "…", "params"?: {…} }`.

`decision: true` forwards the request; `decision: false` returns **403** `FORBIDDEN` (passing any string `context.reason` from the PDP into `error.details.reason` and recording `{ "policy_reason": "…" }` in the audit outcome). Transport errors, timeouts, redirects, non-2xx responses, or invalid JSON return **503** `SERVICE_UNAVAILABLE`.

When `authorizer.mode` is `disabled`, the gateway logs `authorizer: disabled` at warn level at boot and permits every authenticated request.

## Route checks

`POST /access/routes` lets an operator console hide controls the signed-in operator cannot use. Authenticated with the operator JWT; never audited and never forwarded.

```json
POST /access/routes
Authorization: Bearer …
{
  "checks": [
    { "method": "GET", "path": "/services/identity/nodes/01jbx…" },
    { "method": "POST", "path": "/services/api/projects/01jbx…/tasks", "as_member": "01jby…", "reason": "ZD-4821" }
  ]
}
→ 200
{
  "checks": [
    { "allowed": true },
    { "allowed": false }
  ]
}
```

- `checks`: 1 to 100 items, body up to 256 KiB (**413** over cap, **422** on invalid body/items).
- Each item validates the `/services/{service}/{path…}` target, service existence, node chain (and `as_member` if set), and batches valid items into a single AuthZEN `POST {url}/access/v1/evaluations` call (`evaluations_semantic: "execute_all"`). Unmatched services, invalid `as_member`, or missing nodes answer `{ "allowed": false }`.
- When `authorizer.mode` is `disabled`, valid items answer `{ "allowed": true }`.
- Identity or authorizer unavailability answers **503**.

## Client IP

Used as `ip` in audit events and `context.client_ip` in AuthZEN requests.

Defaults to the direct TCP peer. When that peer is in `TRUSTED_PROXIES` (comma-separated addresses and CIDRs), the gateway walks `X-Forwarded-For` from the right past trusted proxies and takes the first untrusted address; anything left of an untrusted hop is ignored.

`TRUSTED_PROXIES` also governs proxy-trust headers: inbound W3C `traceparent` extraction and `X-Forwarded-Proto: https` HSTS detection happen **only** when the direct TCP peer is in `TRUSTED_PROXIES`. Untrusted peers have `X-Forwarded-*`, `Forwarded`, `Traceparent`, `Tracestate`, and `Baggage` stripped. When `TRUSTED_PROXIES` is empty (the default), `X-Forwarded-For` and client `traceparent` are ignored.

## CORS

`CORS_ALLOWED_ORIGINS` lists browser origins allowed to call the gateway. Matching `Origin` headers are echoed with `Vary: Origin`, and preflights are answered directly with **204**, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers` (`Authorization, Content-Type, X-Plat5-As-Member, X-Plat5-Operator-Reason, X-Request-ID, traceparent`), and `Access-Control-Max-Age: 600`. Responses expose `X-Request-ID`. When empty, no CORS headers are sent. Wildcards and credentials mode are not supported.

## Security headers

On every API-port response, errors included:

| Header | Value |
|--------|-------|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |

## Boot, reload and ready

Boot fails on a missing or invalid `CONFIG_FILE`, missing operator IdP config, invalid `TRUSTED_PROXIES`, invalid signing key config, `authorizer.mode: authzen` without `AUTHORIZER_URL`, or `AUDIT_MODE=sync` without `AUDIT_URL`. JWKS, service `/internal/routes` manifests, and (when configured) the control-plane `/internal/services` feed refresh in the background.

`CONFIG_FILE` reloads live via `POST /reload` on `INTERNAL_PORT` or `SIGHUP`. Invalid configs are rejected (**422** on `POST /reload`), leaving the previous config active.

`/health/ready` returns **200** once JWKS has been fetched for all configured issuers (and, when `CONTROL_PLANE_URL` is set, the initial control-plane snapshot is loaded), and **503** otherwise. Identity, authorizer, and `operator-audit` are not part of readiness.

## Errors

All use the Plat5 envelope (Plat5 `docs/reference/standards.md`).

| Case | HTTP / code |
|------|-------------|
| Missing or invalid token | **401** `UNAUTHORIZED`, with `WWW-Authenticate: Bearer` and `details.reason`: `missing`, `expired` or `invalid` |
| Unacceptable path, invalid/unscoped `X-Plat5-As-Member`, member not active, or invalid `X-Plat5-Operator-Reason` | **400** `INVALID_REQUEST` |
| AuthZEN denied | **403** `FORBIDDEN` (with `details.reason` when PDP returned `context.reason`) |
| Path not under `/services/{service}/…`, unknown service, or route node not found | **404** `NOT_FOUND` (node adds `details: { resource: "node", id }`) |
| `/access/routes` body over 256 KiB | **413** `PAYLOAD_TOO_LARGE` |
| Bad `/access/routes` body | **422** `VALIDATION_ERROR` |
| Operator IdP keys never fetched, audit intent not written, identity or authorizer unreachable | **503** `SERVICE_UNAVAILABLE` |
| Upstream unreachable, timed out, or failing mid-response | **502** with the `SERVICE_UNAVAILABLE` code |

## Request log

One `request` line per request, JSON on stdout:

| Field | When |
|-------|------|
| `request_id`, `method`, `status`, `duration_ms` | Always |
| `operator_id`, `operator_email` | Authenticated; the email when the token has one |
| `service`, `route`, `params` | Known service / matched template |
| `root_id`, `node_id` | The route node's chain was found |
| `member_id` | Acting as a member |
| `reason` | `X-Plat5-Operator-Reason` sent |

## Metrics

Prometheus text format on `/metrics`, `INTERNAL_PORT`.

| Metric | Labels | |
|--------|--------|--|
| `operator_unauthenticated_total` | `reason` (`missing`, `expired`, `invalid`) | 401s, which aren't events |
| `operator_authorizer_evaluations_total` | `decision` (`allow`, `deny`, `error`) | AuthZEN evaluations |
| `operator_authorizer_duration_seconds` | `decision` | Histogram of AuthZEN latency |
| `operator_audit_writes_total` | `write` (`intent`, `outcome`), `result` (`ok`, `failed`, `dropped`, `not_found`) | |
| `operator_audit_intent_duration_seconds` | `result` | Histogram. Time the client waited on the intent |
| `operator_audit_outcome_queue` | | Outcomes waiting to be sent |

`operator-audit` also exposes `operator_audit_stale_pending`: events from the last 24 hours still `pending` after 10 minutes, checked every minute.
