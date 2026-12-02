# Operator IdP

This gateway validates signed JWT access tokens (RFC 9068) from one or more trusted operator issuers — Okta, Entra ID, Google Workspace, Keycloak, Plat5 Auth, or any issuer that publishes a JWKS. OIDC discovery, ID tokens, and userinfo endpoints aren't required. Never configure the customer IdP here.

How a caller gets a token is the IdP's business. People typically use authorization code with PKCE; automation typically uses client credentials. This gateway only checks the token.

## Config

Configure either **multi-issuer mode** (`IDP_CONFIG_FILE`, matching Plat5's `schema/idp_auth.json`) or the **single-issuer env shorthand** (`AUTH_*`). The two modes are mutually exclusive; setting both refuses boot.

### Multi-issuer (`IDP_CONFIG_FILE`)

Mount a read-only YAML or JSON file and set `IDP_CONFIG_FILE=/config/idp.yml`:

```yaml
issuers:
  - name: okta-workforce
    issuer: https://corp.okta.com/oauth2/default
    audiences: [plat5-operator]
    subject_claim: sub
    email_claim: email
    policy_claims:
      groups: groups
  - name: ci-automation
    issuer: https://token.actions.githubusercontent.com
    audiences: [plat5-operator]
    subject_claim: sub
```

Per-issuer `policy_claims` maps logical claim names declared in `operator.yml` (`policy_claims: [groups, amr]`) to provider-specific JWT claim keys (including Auth0 URI keys and Cognito keys).

### Single-issuer shorthand (`AUTH_*`)

| Variable | Required | |
|----------|----------|--|
| `AUTH_ISSUER` | yes | Must equal the token's `iss` exactly |
| `AUTH_JWKS_URI` | no | Explicit JWKS URL. When omitted, discovered from `{AUTH_ISSUER}/.well-known/openid-configuration` (falling back to `/.well-known/oauth-authorization-server`). Set explicitly when a container reaches JWKS on an internal address while `iss` stays public |
| `AUTH_ALLOWED_AUDIENCES` | yes | Comma-separated. The token's `aud` must contain one. Empty or wildcard `*` refuses boot |
| `AUTH_OPERATOR_ID_CLAIM` | no | Dotted JSON path to the operator id. Default `sub` |
| `AUTH_OPERATOR_EMAIL_CLAIM` | no | Dotted JSON path to the operator's email, recorded in the operator audit log. Default `email`. Absent in a token, the operator has no email |

Audiences are required and wildcard `*` is forbidden across both modes. An operator IdP issues tokens for many internal applications; without an explicit audience check, a token for any of them would be accepted as an operator token.

## Token checks

All of these, or **401**:

- The signature verifies against a JWKS key matching the header `kid`
- `alg` is asymmetric (RS256, RS384, RS512, ES256, ES384, PS256, PS384, PS512, EdDSA). `none` and HMAC are rejected
- `iss` matches a configured issuer exactly
- `aud` contains one of that issuer's allowed audiences
- `exp` is present and in the future; `nbf`, when present, is in the past. 60 seconds of clock leeway
- The operator id claim is present and a non-empty string

The 401 message stays generic. `details.reason` says `expired`, `invalid` or `missing`. It never echoes the token.

## The actor

| Event field | From |
|-------------|------|
| `actor.issuer` | `iss` |
| `actor.operator_id` | `subject_claim` / `AUTH_OPERATOR_ID_CLAIM` |
| `actor.email` | `email_claim` / `AUTH_OPERATOR_EMAIL_CLAIM`, or `null` |
| `actor.client_id` | `azp`, else `client_id`: the client the token was issued to, such as a console, a CLI or automation. `null` when neither is present |

## Keys

JWKS is fetched at boot for every configured issuer and retried with backoff until it succeeds. Until every issuer's keys are fetched, `/health/ready` is **503**, and a request for an unfetched issuer is **503**: the token can't be judged. Keys are cached and refreshed every 15 minutes. An unknown `kid` triggers a refetch, at most once every 30 seconds. A failed fetch keeps the cached keys.

## Local development

Compose runs [Plat5 Auth](https://github.com/plat5dev/auth) as the operator IdP: its own issuer and database, never the customer one. Dev mode seeds `operator@example.com` / `password` for the browser, and scripts mint a token with `POST /dev/token`. Both are local development only. Plat5 Auth emits standard `sub` and top-level `email` claims by default (opt-out `AUTH_TOKEN_EMAIL=false`), matching the operator defaults `sub` and `email`. See [`compose/README.md`](../../compose/README.md).

## Switching IdPs

With `IDP_CONFIG_FILE`, you can run the old and new workforce IdPs side by side during migration and remove the old issuer once everyone has moved. Audit events keep the `actor.operator_id` they were recorded with beside `actor.issuer`.
