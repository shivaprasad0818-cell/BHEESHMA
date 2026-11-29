#!/bin/sh
# Runs once on first start of the database volume. Creates the restricted application role.
# The owner role (POSTGRES_USER) runs migrations; the app role cannot change schema, bypass row-level security,
# or rewrite the audit log (migration 0002 revokes UPDATE/DELETE/TRUNCATE on audit_logs from it).
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE bheeshma_app LOGIN PASSWORD '${APP_DB_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT CONNECT ON DATABASE ${POSTGRES_DB} TO bheeshma_app;
GRANT USAGE ON SCHEMA public TO bheeshma_app;
ALTER DEFAULT PRIVILEGES FOR ROLE ${POSTGRES_USER} IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO bheeshma_app;
ALTER DEFAULT PRIVILEGES FOR ROLE ${POSTGRES_USER} IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO bheeshma_app;
SQL
