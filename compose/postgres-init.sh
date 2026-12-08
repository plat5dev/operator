#!/bin/sh
# Creates the audit owner and writer roles (docs/internals/audit-storage.md#roles) and the schema the owner
# migrates. Postgres runs this once, on an empty data directory.
set -eu
: "${POSTGRES_USER:?POSTGRES_USER must be set and non-empty}"
: "${POSTGRES_DB:?POSTGRES_DB must be set and non-empty}"
: "${AUDIT_OWNER_PASSWORD:?AUDIT_OWNER_PASSWORD must be set and non-empty}"
: "${AUDIT_WRITER_PASSWORD:?AUDIT_WRITER_PASSWORD must be set and non-empty}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v db_name="$POSTGRES_DB" \
  -v owner_password="$AUDIT_OWNER_PASSWORD" \
  -v writer_password="$AUDIT_WRITER_PASSWORD" <<'SQL'
CREATE ROLE audit_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE audit_writer LOGIN PASSWORD :'writer_password';
CREATE SCHEMA audit AUTHORIZATION audit_owner;

REVOKE CONNECT, TEMPORARY ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO audit_owner, audit_writer;
SQL

# Dev compose only: the operator IdP's database + least-privilege auth_owner / auth_app roles.
if [ -n "${OPERATOR_AUTH_DB:-}" ]; then
  : "${AUTH_OWNER_PASSWORD:?AUTH_OWNER_PASSWORD must be set and non-empty when OPERATOR_AUTH_DB is set}"
  : "${AUTH_APP_PASSWORD:?AUTH_APP_PASSWORD must be set and non-empty when OPERATOR_AUTH_DB is set}"
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v auth_db="$OPERATOR_AUTH_DB" <<'SQL'
CREATE DATABASE :"auth_db";
SQL
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$OPERATOR_AUTH_DB" \
    -v auth_db="$OPERATOR_AUTH_DB" \
    -v auth_owner_pw="$AUTH_OWNER_PASSWORD" \
    -v auth_app_pw="$AUTH_APP_PASSWORD" <<'SQL'
CREATE ROLE auth_owner LOGIN PASSWORD :'auth_owner_pw';
CREATE ROLE auth_app LOGIN PASSWORD :'auth_app_pw';
CREATE SCHEMA users AUTHORIZATION auth_owner;

REVOKE CONNECT, TEMPORARY ON DATABASE :"auth_db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"auth_db" TO auth_owner, auth_app;
SQL
fi
