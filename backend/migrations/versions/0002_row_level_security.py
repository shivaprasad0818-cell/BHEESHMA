"""Row-level security on tenant tables (PostgreSQL) and append-only audit log for the application role

Revision ID: 0002
Revises: 0001
"""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TABLES = ["assets", "scan_authorizations", "scan_jobs", "scan_results", "vulnerabilities", "vulnerability_evidence",
          "remediation_tasks", "reports", "subscriptions"]

# Frozen copy of the policy SQL as of this revision (app/db/rls.sql is the editable source for dev setups).
RLS_SQL = r"""-- Row-level security for tenant data tables (PostgreSQL only).
-- The application role must NOT be a superuser and must not bypass RLS.
-- Context is set per transaction by app.db.session.set_tenant_context():
--   app.current_org  = caller's organization_id
--   app.is_platform  = 'on' only for Super Admin sessions
-- Identity tables (users, roles, sessions, ...) are scoped in the service layer
-- because login must read them before a tenant is known; tests cover that scoping.

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'assets', 'scan_authorizations', 'scan_jobs', 'scan_results',
    'vulnerabilities', 'vulnerability_evidence', 'remediation_tasks',
    'reports', 'subscriptions'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
    EXECUTE format($p$
      CREATE POLICY tenant_isolation ON %I
        USING (
          current_setting('app.is_platform', true) = 'on'
          OR organization_id::text = current_setting('app.current_org', true)
        )
        WITH CHECK (
          current_setting('app.is_platform', true) = 'on'
          OR organization_id::text = current_setting('app.current_org', true)
        )$p$, t);
  END LOOP;
END $$;

"""


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(RLS_SQL)
    # If the application connects as a separate role, it may append to but never rewrite the audit log.
    op.execute("""DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bheeshma_app') THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM bheeshma_app;
      END IF; END $$;""")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in TABLES:
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
