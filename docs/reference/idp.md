# Operator IdP

This gateway validates signed JWT access tokens (RFC 9068) from one or more trusted operator issuers—Okta, Entra ID, Google Workspace, Keycloak, Plat5 Auth, or any issuer publishing a JWKS. OIDC discovery, ID tokens, and userinfo endpoints are not required. Never configure the customer IdP here.

Token issuance is left to the IdP: people typically use authorization code with PKCE, and automation typically uses client credentials. This gateway only validates the token.

## Config

Configure either **multi-issuer mode** (`IDP_CONFIG_FILE`, matching Plat5's `schema/idp_auth.json`) or the **single-issuer env shorthand** (`AUTH_*`). The two modes are mutually exclusive; setting both fails boot.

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
| `AUTH_ALLOWED_AUDIENCES` | yes | Comma-separated list; the token's `aud` must contain one. Empty or wildcard `*` fails boot |
| `AUTH_OPERATOR_ID_CLAIM` | no | Dotted JSON path to the operator id. Default `sub` |
| `AUTH_OPERATOR_EMAIL_CLAIM` | no | Dotted JSON path to the operator's email, recorded in the operator audit log. Default `email`. If absent from the token, `actor.email` is `null` |

Audiences are required and wildcard `*` is forbidden across both modes. An operator IdP issues tokens for many internal applications; without an explicit audience check, a token for any of them would be accepted as an operator token.

## Token checks

Every check below must pass, or the gateway returns **401**:

- The signature verifies against a JWKS key matching the header `kid`
- `alg` is asymmetric (RS256, RS384, RS512, ES256, ES384, PS256, PS384, PS512, EdDSA). `none` and HMAC are rejected
- `iss` matches a configured issuer exactly
- `aud` contains one of that issuer's allowed audiences
- `exp` is present and in the future; `nbf`, when present, is in the past. 60 seconds of clock leeway
- The operator id claim is present and a non-empty string

The 401 message stays generic, with `details.reason` set to `expired`, `invalid`, or `missing`. Tokens are never echoed.

## The actor

| Event field | From |
|-------------|------|
| `actor.issuer` | `iss` |
| `actor.operator_id` | `subject_claim` / `AUTH_OPERATOR_ID_CLAIM` |
| `actor.email` | `email_claim` / `AUTH_OPERATOR_EMAIL_CLAIM`, or `null` |
| `actor.client_id` | `azp`, else `client_id`: the client the token was issued to, such as a console, a CLI or automation. `null` when neither is present |

## Keys

JWKS is fetched at boot for every configured issuer and retried with backoff until it succeeds. Until every issuer's keys are loaded, `/health/ready` returns **503**, and requests for an unfetched issuer return **503** because the token cannot be verified. Keys refresh every 15 minutes; an unknown `kid` triggers a refetch at most once every 30 seconds. Failed refreshes keep the cached keys.

## Local development

Compose runs [Plat5 Auth](https://github.com/plat5dev/auth) as the operator IdP with its own issuer and database, separate from the customer IdP. Dev mode seeds `operator@example.com` / `password` for browser sign-in and exposes `POST /dev/token` for scripts (both local-dev only). Plat5 Auth emits standard `sub` and top-level `email` claims by default (opt out with `AUTH_TOKEN_EMAIL=false`), matching the operator defaults. See [`compose/README.md`](../../compose/README.md).

## Switching IdPs

With `IDP_CONFIG_FILE`, you can run old and new workforce IdPs side by side during a migration and remove the old issuer once everyone has moved. Audit events retain the recorded `actor.operator_id` alongside `actor.issuer`.
