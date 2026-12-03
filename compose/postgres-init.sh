#!/bin/sh
# Creates the audit owner and writer roles (docs/internals/audit-storage.md#roles) and the schema the owner
# migrates. Postgres runs this once, on an empty data directory.
set -eu
[ -n "${AUDIT_OWNER_PASSWORD:-}" ] || { echo "AUDIT_OWNER_PASSWORD must be set" >&2; exit 1; }
[ -n "${AUDIT_WRITER_PASSWORD:-}" ] || { echo "AUDIT_WRITER_PASSWORD must be set" >&2; exit 1; }
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v owner_password="$AUDIT_OWNER_PASSWORD" -v writer_password="$AUDIT_WRITER_PASSWORD" <<'SQL'
CREATE ROLE audit_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE audit_writer LOGIN PASSWORD :'writer_password';
CREATE SCHEMA audit AUTHORIZATION audit_owner;
SQL
# Dev compose only: the operator IdP's database + least-privilege auth_owner / auth_app roles.
if [ -n "${OPERATOR_AUTH_DB:-}" ]; then
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -c "CREATE DATABASE \"$OPERATOR_AUTH_DB\""
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$OPERATOR_AUTH_DB" \
    -v auth_owner_pw="${AUTH_OWNER_PASSWORD:-auth_owner}" \
    -v auth_app_pw="${AUTH_APP_PASSWORD:-auth_app}" <<'SQL'
CREATE ROLE auth_owner LOGIN PASSWORD :'auth_owner_pw';
CREATE ROLE auth_app LOGIN PASSWORD :'auth_app_pw';
CREATE SCHEMA users AUTHORIZATION auth_owner;
SQL
fi
