# Operator docs

`docs/` is authoritative: concepts define the rules, reference defines the shapes, and [`concepts/model.md`](concepts/model.md) wins on conflict. Plat5's docs govern Plat5's side of shared contracts (service APIs, headers, and [`standards.md`](https://github.com/plat5dev/plat5/blob/master/docs/reference/standards.md)).

## Concepts

| Doc | What it decides |
|-----|-----------------|
| [model](concepts/model.md) | Operators, services, node chains, acting as a member, principles, and plane boundaries |
| [requests](concepts/requests.md) | Request lifecycle, default-closed service routing, node resolution, AuthZEN, and forwarding |
| [audit](concepts/audit.md) | Operator audit events, intent/outcome delivery, service headers, export, and pruning |

## Reference

| Doc | |
|-----|--|
| [config](reference/config.md) | Portable `operator.yml`: route discovery, `authorizer`, `policy_claims`, reload |
| [headers](reference/headers.md) | Headers read, set, stripped, and `X-Plat5-Signature` v2 (`plane=operator`) |
| [gateway](reference/gateway.md) | Identity cache, AuthZEN, `/access/routes`, `TRUSTED_PROXIES`, CORS, errors, metrics |
| [idp](reference/idp.md) | Operator JWT validation (`IDP_CONFIG_FILE` and `AUTH_*`) |
| [env](reference/env.md) | Gateway, `operator-audit`, and test environment variables |
| [api/operator-audit](reference/api/operator-audit.md) | Operator audit event schema, read API, internal writes, and cursor export feed |

## Internals & runbook

| Doc | |
|-----|--|
| [audit storage](internals/audit-storage.md) | Partitioned schema, owner/writer roles, retention pruning |
| [`compose/`](../compose/README.md) | Standalone dev and prod Compose runbook |
