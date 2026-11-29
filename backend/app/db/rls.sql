-- Row-level security for tenant data tables (PostgreSQL only).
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

-- Audit log: append-only for the application role.
-- Run as the table owner, substituting the real application role name:
--   REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM bheeshma_app;
