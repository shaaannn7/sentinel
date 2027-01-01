#!/bin/sh
# Provision a non-owner, non-superuser application role so PostgreSQL Row-Level Security (RLS)
# is enforced on runtime API and worker queries while Alembic migrations run as the owner role.
set -eu

APP_USER="${POSTGRES_APP_USER:-sentinel_app}"
APP_PASSWORD="${POSTGRES_APP_PASSWORD:-}"
DB_NAME="${POSTGRES_DB:-sentinel}"
OWNER_USER="${POSTGRES_USER:-sentinel}"

if [ -z "$APP_PASSWORD" ]; then
  echo "POSTGRES_APP_PASSWORD is empty; skipping non-owner RLS role creation." >&2
  exit 0
fi

psql -v ON_ERROR_STOP=1 --username "$OWNER_USER" --dbname "$DB_NAME" \
  -v app_user="$APP_USER" \
  -v app_password="$APP_PASSWORD" \
  -v owner_user="$OWNER_USER" <<'EOSQL'
SELECT format(
  'CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
  :'app_user',
  :'app_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')\gexec

SELECT format(
  'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
  :'app_user',
  :'app_password'
)\gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'app_user')\gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'app_user')\gexec
SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', :'app_user')\gexec
SELECT format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', :'app_user')\gexec
SELECT format(
  'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I',
  :'owner_user',
  :'app_user'
)\gexec
SELECT format(
  'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %I',
  :'owner_user',
  :'app_user'
)\gexec
EOSQL
