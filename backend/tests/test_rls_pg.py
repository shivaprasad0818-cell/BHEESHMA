"""Row-level security on a real PostgreSQL, using a restricted (non-superuser) application role.

Skipped unless TEST_PG_ADMIN_URL points at a throwaway server, e.g.
  TEST_PG_ADMIN_URL=postgresql+psycopg://postgres@/postgres?host=/tmp&port=5433 pytest tests/test_rls_pg.py
It creates and drops its own database, so never point it at real data."""
import os
import subprocess
import sys
import uuid

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import sessionmaker

ADMIN = os.environ.get("TEST_PG_ADMIN_URL")
pytestmark = pytest.mark.skipif(not ADMIN, reason="TEST_PG_ADMIN_URL not set")


@pytest.fixture(scope="module")
def pg():
    from app.db.session import set_tenant_context
    from app.models.models import Asset, AssetType, AuthzStatus, Organization
    name = f"bheeshma_rls_{uuid.uuid4().hex[:8]}"
    admin = create_engine(ADMIN, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
        c.execute(text("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='bheeshma_app') THEN "
                       "CREATE ROLE bheeshma_app LOGIN PASSWORD 'app-test-only' NOSUPERUSER NOBYPASSRLS; END IF; END $$"))
    owner_url = make_url(ADMIN).set(database=name)
    env = {**os.environ, "DATABASE_URL": owner_url.render_as_string(hide_password=False), "JWT_SECRET": "j" * 40}
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], env=env, capture_output=True, text=True, cwd=os.path.dirname(os.path.dirname(__file__)))
    assert r.returncode == 0, r.stderr
    owner = create_engine(owner_url)
    with owner.begin() as c:
        c.execute(text("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO bheeshma_app"))
        c.execute(text("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO bheeshma_app"))
        c.execute(text("REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM bheeshma_app"))     # as the migration does when the role exists first
    ids = {}
    with sessionmaker(bind=owner)() as s:                       # superuser: bypasses RLS, used only for fixtures
        for k in ("a", "b"):
            o = Organization(name=f"Org {k}", contact_email=f"{k}@x.example.com")
            s.add(o); s.flush(); ids[k] = o.id
            s.add(Asset(organization_id=o.id, name=f"asset {k}", asset_type=AssetType.domain, target=f"{k}.example.com", authorization_status=AuthzStatus.verified))
        s.commit()
    app_engine = create_engine(owner_url.set(username="bheeshma_app", password="app-test-only"))
    yield {"Session": sessionmaker(bind=app_engine, expire_on_commit=False), "ids": ids, "ctx": set_tenant_context, "Asset": Asset}
    app_engine.dispose(); owner.dispose()
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))


def session(pg, org=None, platform=False):
    s = pg["Session"]()
    pg["ctx"](s, pg["ids"][org] if org else None, platform)
    return s


def test_app_role_is_restricted(pg):
    with session(pg) as s:
        sup, byp = s.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")).one()
        assert (sup, byp) == (False, False)


def test_no_context_sees_nothing(pg):
    with session(pg) as s:
        assert s.scalar(select(func.count()).select_from(pg["Asset"])) == 0


def test_tenant_sees_only_own_rows(pg):
    A = pg["Asset"]
    with session(pg, "a") as s:
        assert [a.name for a in s.scalars(select(A))] == ["asset a"]
        assert s.scalar(select(A).where(A.organization_id == pg["ids"]["b"])) is None       # even when asking for the other tenant by id


def test_platform_context_sees_all(pg):
    with session(pg, platform=True) as s:
        assert s.scalar(select(func.count()).select_from(pg["Asset"])) == 2


def test_cannot_write_into_another_tenant(pg):
    A = pg["Asset"]
    with session(pg, "a") as s:
        s.add(A(organization_id=pg["ids"]["b"], name="planted", asset_type=A.asset_type.type.enum_class.domain, target="evil.example.com",
                authorization_status=A.authorization_status.type.enum_class.unverified))
        with pytest.raises(DBAPIError):
            s.commit()


def test_cannot_update_or_delete_other_tenant_rows(pg):
    with session(pg, "a") as s:
        r1 = s.execute(text("UPDATE assets SET name='hacked' WHERE organization_id = :o"), {"o": pg["ids"]["b"]})
        r2 = s.execute(text("DELETE FROM assets WHERE organization_id = :o"), {"o": pg["ids"]["b"]})
        assert (r1.rowcount, r2.rowcount) == (0, 0)
        s.commit()
    with session(pg, "b") as s:
        assert [a.name for a in s.scalars(select(pg["Asset"]))] == ["asset b"]


def test_context_does_not_leak_between_transactions(pg):
    s = pg["Session"]()
    pg["ctx"](s, pg["ids"]["a"], False)
    assert s.scalar(select(func.count()).select_from(pg["Asset"])) == 1
    s.commit()
    pg["ctx"](s, pg["ids"]["b"], False)
    assert [a.name for a in s.scalars(select(pg["Asset"]))] == ["asset b"]
    s.close()


def test_audit_log_is_append_only_for_app_role(pg):
    with session(pg, "a") as s:
        s.execute(text("INSERT INTO audit_logs (action, outcome, detail, prev_hash, row_hash, created_at) VALUES ('t','success','{}',:h,:h,now())"), {"h": "0" * 64})
        s.commit()
        for stmt in ("UPDATE audit_logs SET action='x'", "DELETE FROM audit_logs", "TRUNCATE audit_logs"):
            with pytest.raises(ProgrammingError):
                s.execute(text(stmt))
            s.rollback()
