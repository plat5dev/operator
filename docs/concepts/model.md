# Model

> The operator plane's concepts and principles. When another doc disagrees with this page, the other doc is wrong.

The operator plane is a second front door onto the services a Plat5 deployment runs. Perimeter and hierarchy access live at the front door (Plat5 `docs/concepts/model.md`, principle 3): services never validate JWTs or re-implement hierarchy RBAC, so any trusted front door on the private network can call them (optionally authenticated with plane-separated `X-Plat5-Signature` v2). This front door is for operators: it validates a token from a configured operator IdP, matches a declared service route, resolves any Plat5 node chain on the route, records the request in the operator audit log, asks an OpenID AuthZEN 1.0 authorizer whether the operator may call it, and forwards the service's own path, by node id.

```
operator token  →  operator gateway  →  /services/{service}/{path}  →  service
customer cred   →  Plat5 gateway     →  /orgs/{slug}/…              →  same service, same API
```

Neither gateway calls the other. This gateway serves no UI, stores no accounts, and stores nothing about customers.

## Concepts

| Concept | What it is |
|---|---|
| **Operator** | A person or automation running the deployment, holding a token from a configured operator IdP. Its id is a claim of that token, unique within the issuer ([`reference/idp.md`](../reference/idp.md)) |
| **Operator IdP** | One or more trusted JWT issuers configured via multi-issuer `IDP_CONFIG_FILE` or single-issuer `AUTH_*` environment variables ([`reference/idp.md`](../reference/idp.md)). Never the customer IdP |
| **Service** | A named upstream reached at `/services/{service}/{path…}`, wired via portable `operator.yml`, core-service environment variables (`IDENTITY_URL`, `PLAT5_AUDIT_URL`, `OPERATOR_AUDIT_URL`, `AUDIT_URL`), and/or read-only control-plane discovery (`CONTROL_PLANE_URL` → `GET /internal/services`) ([`reference/config.md`](../reference/config.md)) |
| **Route template** | A declared `(method, path)` entry from explicit `operator.yml` `routes:`, a service's self-description manifest (`GET {internal_url}/internal/routes`), or Plat5 control-plane discovery (`GET /internal/services`). Templates act as a **default-closed allowlist** (unlisted paths on a known service return **404** unless the service explicitly sets `allow_unlisted_routes: true`), normalize `route` in audit/policy, and identify the route's `node` param |
| **Route node** | The path param holding the Plat5 node a matched route template addresses (`node`) |
| **Chain** | The route node and its ancestors, root first, as Plat5 identity has them. The service gets it as `X-Plat5-<Kind>-Id` headers, as from Plat5's gateway |
| **Acting as a member** | `X-Plat5-As-Member: <member_id>` on a node-scoped request. The service is told that member's id, so what the request writes is authored by a real member of the tree ([requests](requests.md#acting-as-a-member)) |
| **Reason** | Optional `X-Plat5-Operator-Reason` header (e.g. a ticket or incident id), recorded in the operator audit log and passed to the authorizer |
| **Authorizer** | An external OpenID AuthZEN 1.0 PDP (such as Topaz or Cerbos) deciding every request live, with no cache, failing closed. May be set to `mode: disabled` explicitly for local development or external enforcement |
| **Operator audit log** | One event per authenticated request, in the operator plane's own Postgres ([`concepts/audit.md`](audit.md)). Not a Plat5 log |
| **Console** | A client of this API, in its own repo |

## Actor and target

| | Operator plane | Plat5 gateway |
|--|----------------|---------------|
| Who is calling | An operator | A person or service account |
| How the target is named | `/services/{service}/{upstream_path…}`, by node id | Slugs or ids in the edge path, rewritten to the service's path |
| Who may call | Decided live by the AuthZEN authorizer (or any authenticated operator when `authorizer.mode: disabled`) | The ancestor rule over the caller's bindings, or customer AuthZEN PDP |
| What the service is told | The upstream path; the chain, when the route names a node; `X-Plat5-Operator-Id`; the member only when acting as one; optional `X-Plat5-Signature` v2 (`plane=operator`) | The rewritten path, the chain, the member; on a user route, the user id; optional `X-Plat5-Signature` v2 (`plane=customer`) |
| Where it's recorded | The operator audit log | The tree's audit log |

The operator is the actor. The service and path are the target. The service implements the action against the path. It may record who acted, from the headers, and may verify `X-Plat5-Signature` v2 to confirm requests came from the trusted gateway, but it never decides operator access from caller headers: access is the front door's.

The operator id is not a customer member, not a customer user, and not a customer IdP subject. It's never written into the path.

## Principles

1. **The operator is the actor; `/services/{service}/{path}` is the target.** Node ids in the path, never slugs. The operator id is never in the path.
2. **One-way dependency onto Plat5.** Plat5 knows nothing about the operator plane. This gateway never calls Plat5's customer gateway; it optionally reads Plat5's control-plane catalog (`GET /internal/services`) and service self-description manifests (`GET /internal/routes`) for routing, and calls Plat5 identity's documented service API for node chains and member checks.
3. **Services are told what Plat5's gateway would tell them, and portable config holds no secrets or deployment URLs.** Forwarded requests carry only the route node's chain, a member id when explicitly acting as one, `X-Plat5-Operator-Id`, and (when configured) a plane-separated `X-Plat5-Signature` v2 (`plane=operator`). Meanwhile, portable `operator.yml` declares policy shape (`authorizer.mode`, `policy_claims`, optional route overrides) with no secrets or hardcoded deployment URLs — core service URLs (`IDENTITY_URL`, `IDENTITY_INTERNAL_URL`, `PLAT5_AUDIT_URL`, `PLAT5_AUDIT_INTERNAL_URL`, `OPERATOR_AUDIT_URL`, `AUDIT_URL`, `CONTROL_PLANE_URL`) and credentials (`AUTHORIZER_URL`, `AUTHORIZER_TOKEN`, `IDP_CONFIG_FILE` / `AUTH_*`, `OPERATOR_UPSTREAM_SIGNING_KEY`) come from environment variables.
4. **A member id only by saying so.** `X-Plat5-As-Member`, on a node-scoped request, for a member active in the route node's tree. Access is still the operator's (decided by the authorizer), never the member's.
5. **Default-closed routing; every authenticated request is recorded before it's answered.** Unlisted paths return **404** unless a service explicitly sets `allow_unlisted_routes: true`. Audit is on or off for the deployment, and on by default.
6. **Configured operator IdPs are the only source of who is an operator.** Single-issuer (`AUTH_*`) or multi-issuer (`IDP_CONFIG_FILE`); no accounts, passwords, or sessions here.
7. **Authorization lives in an external AuthZEN PDP.** No role, group, or allow-list logic is hardcoded in this gateway. Every request is evaluated live (no cache) when `authorizer.mode: authzen`, failing closed.

## Where each decision lives

| Question | Decided by |
|---|---|
| Who is this operator? | A configured operator IdP (`IDP_CONFIG_FILE` or `AUTH_*`), from the token |
| Which service and upstream path? | `/services/{service}/{path…}`, resolved against `operator.yml`, service `/internal/routes` manifests, and optional control-plane `/internal/services` discovery (default-closed) |
| Which node? | The matched route template's `node` param; Plat5 identity, for its chain |
| May this operator call this route, act as a member, or omit a reason? | The external OpenID AuthZEN 1.0 authorizer (or allowed when `authorizer.mode: disabled`) |
| Who authored a write? | The member acted as, when the request sends `X-Plat5-As-Member`; otherwise nobody |
| Who did it, and why? | The operator audit log (`actor`, `acting_as`, `reason`) |
| Is it valid for the resource's current state? | The service |

## Boundaries

### What it's for

Operator work on a Plat5 deployment's customers: browsing the tree, fixing data during an incident, restoring a deleted project, suspending a person, recovering an org that lost its last admin. Each of these is a call to a service's own API at `/services/{service}/{path…}` by node id, authorized by an external AuthZEN PDP and recorded in the operator audit log.

Support that a customer should see and consent to is a binding in the customer's tree, not this plane: a time-limited or revocable support role the customer binds (Plat5 `docs/concepts/access.md`). This plane is for what happens without the customer in the loop.

### Not in the operator plane

Do not add these because they would be convenient:

- Serving UI or static files
- Operator accounts, passwords, cookies, or sessions
- API keys
- Built-in role, group, or allow-list rules in this gateway. Narrowing who may call (including when `X-Plat5-As-Member` or `X-Plat5-Operator-Reason` is allowed or required) is the external AuthZEN authorizer's job
- Guessing node ids by scanning arbitrary path segments for ULIDs
- A member id without `X-Plat5-As-Member`, or applying the member's bindings or permissions to the request
- Operator headers, roles, endpoints, or rules in Plat5, or values for Plat5's headers that Plat5 doesn't define. This plane's own headers are `X-Plat5-Operator-Id` (to services) and `X-Plat5-Operator-Reason` (from clients, never forwarded)
- The customer IdP, or a customer member or user, as an operator
- Calling Plat5's customer gateway, or writing to Plat5's control plane
- Slug resolution. Operators address nodes by id
- Filtering a response body, or asking a service to filter by operator
- Minting customer credentials, or writing another product's database
- Audit on for some routes or operators and off for others
- 401s, query strings, bodies, tokens, or claims other than the actor fields in an audit event
- A client-chosen request id
- Operator events in a Plat5 tree's log, or Plat5's audit service or database as the operator log's store
- Updating or deleting audit events through an API, or running `operator-audit` as a role that can delete
- Reading inside `X-Plat5-Audit-Details`

### What this is not

- A UI host
- An IdP, an account store, or a session store
- A dependency of Plat5 (Plat5 never depends on the operator plane)
- A place that stores customer people, orgs, or members
- The system that decides a member's permissions inside an org

### Costs accepted knowingly

- Every authenticated request waits on one internal audit intent write before it's answered. That's the price of "no request reaches a service unrecorded".
- When `authorizer.mode: authzen`, every valid request waits on a live, uncached AuthZEN evaluation before forwarding. Operator traffic is low-volume and high-privilege; instant revocation matters more than caching.
- A route that names a node waits on identity for the node's chain on its first request. Chains are cached for good after that, since nodes never move.
- Ids in a query string or a body aren't seen by this gateway. A route whose body names a second customer is recorded on its path alone.

## Next

| To understand | Read |
|---|---|
| How a request is decided, routing, acting as a member, authorization, forwarding | [`concepts/requests.md`](requests.md) |
| What the operator audit log records | [`concepts/audit.md`](audit.md) |
