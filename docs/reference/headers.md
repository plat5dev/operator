# Headers

Every header this gateway sets, strips or reads. Plat5 defines `X-Plat5-*` headers other than `X-Plat5-Operator-Id` and `X-Plat5-Operator-Reason` (Plat5 `docs/reference/headers.md`); this gateway sends Plat5's headers with Plat5's meaning and values. Why: [requests](../concepts/requests.md).

## From clients

| Header | When | Value |
|--------|------|-------|
| `X-Plat5-As-Member` | Optional, on node-scoped routes | Member id to act as, active in the route node's root tree. Read by this gateway, passed to AuthZEN, never forwarded |
| `X-Plat5-Operator-Reason` | Optional, on any service route | Support ticket or incident reference (trimmed valid UTF-8, no control chars, 1–256 characters, single header). Recorded in `operator-audit`, passed to AuthZEN, never forwarded |

## To services

| Header | When | Value |
|--------|------|-------|
| `X-Plat5-Operator-Id` | Every request | The operator id claim ([`reference/idp.md`](idp.md)). This plane's own header |
| `X-Plat5-<Kind>-Id` | The matched route template has `node` | One per node in its chain, as Plat5 sends them: the kind in title case, `_` becoming `-` (`project` → `X-Plat5-Project-Id`) |
| `X-Plat5-Member-Id` | Acting as a member | The member from `X-Plat5-As-Member`, active in the chain's root |
| `X-Request-ID` | Every request | Generated here (or preserved when valid). A client's invalid value is replaced |
| `traceparent` | Every request (when tracing is active) | Gateway's active W3C trace context. Inbound `traceparent` is extracted **only** when the direct TCP peer is in `TRUSTED_PROXIES`; raw client `traceparent`/`tracestate`/`baggage` headers are always cleared before injection |
| `Content-Digest` | When `OPERATOR_UPSTREAM_SIGNING_KEY` is set and request body is non-empty and ≤ 64 KiB | RFC 9530 SHA-256 digest (`sha-256=:<standard_base64>:`) computed by this gateway and bound into `X-Plat5-Signature` v2. Streaming bodies > 64 KiB omit the header (empty digest line in signature payload) |
| `X-Plat5-Signature` | When `OPERATOR_UPSTREAM_SIGNING_KEY` is set | Ed25519 request signature in Plat5's **`v2`** format: `v2,plane=operator,kid=<kid>,t=<unix_seconds>,sig=<base64url_nopad>` (see [Upstream signing v2](#upstream-signing-v2)) |

Never sent: the operator's token, the operator's email or claims, `X-Plat5-Operator-Reason`, `X-Plat5-User-Id`, the member's bindings.

### Upstream signing (`v2`)

When `OPERATOR_UPSTREAM_SIGNING_KEY` (and optional `OPERATOR_UPSTREAM_SIGNING_KEY_ID`) is configured, the operator gateway signs every forwarded upstream request with Ed25519 in **`v2`** format, strictly plane-separated from Plat5's customer gateway (`plane=customer`):

```
X-Plat5-Signature: v2,plane=operator,kid=<kid>,t=<unix_seconds>,sig=<base64url_nopad>
```

Canonical UTF-8 payload signed (newline-delimited):

```
v2
operator
<kid>
<t>
<lowercase_authority>
<UPPERCASE_METHOD>
<path_and_query>
<X-Request-ID>
<Content-Digest>
<sorted x-plat5-* headers as lowercase-name:value>
```

- **Plane separation:** `plane=operator` uses its own Ed25519 keypair (`OPERATOR_UPSTREAM_SIGNING_KEY` / `OPERATOR_SIGNING_PUBLIC_KEYS`), never the customer gateway's key (`UPSTREAM_SIGNING_KEY` / `UPSTREAM_SIGNING_PUBLIC_KEYS` with `plane=customer`). Verifiers look up `kid` strictly in the key ring matching `plane`.
- **Authority & body binding:** `<lowercase_authority>` binds the upstream `Host`, and `<Content-Digest>` binds the RFC 9530 SHA-256 body digest (empty line for empty or > 64 KiB streaming bodies).
- **Clock skew:** Verifiers enforce **±60 seconds** (`DefaultMaxSkew`) against UTC wall clock `t`.

## Stripped

| Header | Direction | Why |
|--------|-----------|-----|
| `Authorization`, `Cookie`, `X-API-Key` | Request | The operator's credential, or one that isn't accepted here. Never reaches a service |
| Every `X-Plat5-*`, `Content-Digest` | Request, before this gateway sets its own | A client can't name a node, a member, a reason, an operator, a signature, or a body digest (`X-Plat5-As-Member` and `X-Plat5-Operator-Reason` are read here first) |
| `Traceparent`, `Tracestate`, `Baggage` | Request, before injection | Prevent untrusted clients from spoofing trace context (extracted only from `TRUSTED_PROXIES`) |
| `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Port`, `Forwarded` | Request, when direct TCP peer is not in `TRUSTED_PROXIES` | Prevent untrusted callers from spoofing proxy metadata |
| `X-Request-ID` | Request and response | This gateway owns the request id |
| Every `X-Plat5-Audit-*` | Response | What the service tells the audit log ([audit](../concepts/audit.md#what-a-service-adds)). Read first when audit is on; stripped on every route, audit on or off |
| `Access-Control-*` | Response | This gateway owns CORS |

## From services

| Header | Read |
|--------|------|
| `X-Plat5-Audit-Details` | Into the event's `details` |
| `X-Plat5-Audit-Created` | Into the event's `created_id` |
| `X-Plat5-Audit-Nodes`, `X-Plat5-Audit-Member` | Not read. Stripped |
