# Compose

In a Plat5 project, `plat5 start` manages the operator stack automatically via its operator module, sharing the project's Postgres and Plat5 network alongside an operator IdP and operator console. Use the files here to run operator standalone — either in dev alongside Plat5's Compose stack, or in production.

## Dev

Runs the operator gateway, Plat5 Auth as the operator IdP (`operator-auth`), an echo service that returns the forwarded request, and the operator audit stack (Postgres plus `operator-audit`). `operator-audit-migrate` runs once as the schema owner; `operator-audit` serves using a writer role that cannot modify or delete events.

The gateway reaches Plat5's control plane, identity, and audit on Plat5's compose network, so start Plat5 first.

```bash
# In the plat5 repo
docker compose -f compose/docker-compose.yml up -d --build control-plane identity audit

# Here
docker compose up --build
```

Set `PLAT5_NETWORK` if Plat5's network is not `plat5_plat5`.

| URL | |
|-----|--|
| `http://localhost:5410` | Gateway API (`OPERATOR_PORT` to change the host port) |
| `http://localhost:8004/health/ready` | Health. `/metrics` beside it |
| `http://localhost:8005/metrics` | operator-audit metrics |
| `http://localhost:5411` | Operator IdP (Plat5 Auth). User `operator@example.com`, password `password` |

Get a token:

```bash
TOKEN=$(curl -s -X POST http://localhost:5411/dev/token \
  -H 'Content-Type: application/json' \
  -d '{"email":"operator@example.com","client_id":"operator-console"}' | jq -r .access_token)
op() { curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }
```

Create an organization, add a member, and act as them (every service is called under `/services/{service}/{path}`):

```bash
ORG=$(op -X POST http://localhost:5410/services/identity/roots/organization -d '{"display_name":"Acme"}' | jq -r .id)
DANA=$(op -X POST http://localhost:5410/services/identity/nodes/$ORG/members \
  -d '{"idp":{"issuer":"http://localhost:5401","subject":"dana"},"role":"member"}' | jq -r .id)

# Created as Dana: she gets creator_role on the project.
PROJECT=$(op -X POST -H "X-Plat5-As-Member: $DANA" -H "X-Plat5-Operator-Reason: DEV-1" \
  http://localhost:5410/services/identity/nodes/$ORG/children/project -d '{"display_name":"Apps"}' | jq -r .id)
op "http://localhost:5410/services/identity/nodes/$PROJECT/bindings?inherited=false" | jq

# What a service is sent: the chain, the member, the operator. No credential or reason header.
op -H "X-Plat5-As-Member: $DANA" http://localhost:5410/services/echo/nodes/$PROJECT/echo

# Read the operator audit log for the org and everything below it:
op "http://localhost:5410/services/operator-audit/operator-audit-events?node_id=$ORG" | jq
```

## Prod

```bash
cp .env.template .env   # set OPERATOR_VERSION, AUTH_*, AUTHORIZER_URL (or AUTHORIZER_MODE=disabled), and the Postgres passwords
docker compose -f docker-compose.prod.yml --env-file .env up -d
```

Mount your deployment's portable `operator.yml` (`CONFIG_FILE`) with your services and `authorizer` mode, and configure `CONTROL_PLANE_URL`, `IDENTITY_URL`, `AUTHORIZER_URL`, and `AUDIT_MODE` in `.env` ([`docs/reference/config.md`](../docs/reference/config.md)).
