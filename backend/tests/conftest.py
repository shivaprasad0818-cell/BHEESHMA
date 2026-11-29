import os

from cryptography.fernet import Fernet

# Must be set before the app is imported.
os.environ.update({
    "DATABASE_URL": os.environ.get("TEST_DATABASE_URL", "sqlite://"),
    "JWT_SECRET": "test-secret-" + "x" * 40,
    "FIELD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "COOKIE_SECURE": "false",
    "REQUIRE_EMAIL_VERIFICATION": "true",
    "MAX_FAILED_LOGINS": "5",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.authz.permissions import DEFAULT_TENANT_CEILING  # noqa: E402
from app.core import mailer  # noqa: E402
from app.core.security import hash_password, utcnow  # noqa: E402
from app.companies.service import set_subscription  # noqa: E402
from app.db.seed import create_super_admin, seed_rbac  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import Base, Organization, OrgStatus, Role, User, UserRole  # noqa: E402
from sqlalchemy import select  # noqa: E402

PASSWORD = "Str0ng!Passphrase#1"


# RLS mode: run the suite as the restricted application role on PostgreSQL.
#   TEST_DATABASE_URL = URL of the restricted role (NOSUPERUSER, NOBYPASSRLS)
#   TEST_RLS_DDL_URL  = URL of the schema owner, used only to drop/create tables and apply policies between tests
# Fixtures that seed data act with platform context, as a worker would; the code under test sets its own context per request.
RLS_DDL_URL = os.environ.get("TEST_RLS_DDL_URL")


def _rebuild_schema():
    if not RLS_DDL_URL:
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        return
    from pathlib import Path
    from sqlalchemy import create_engine, text
    ddl = create_engine(RLS_DDL_URL)
    Base.metadata.drop_all(ddl)
    Base.metadata.create_all(ddl)
    with ddl.begin() as c:
        c.execute(text((Path(__file__).resolve().parents[1] / "app" / "db" / "rls.sql").read_text().split("-- Audit log: append-only")[0]))
        c.execute(text("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO bheeshma_app"))
        c.execute(text("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO bheeshma_app"))
        c.execute(text("REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM bheeshma_app"))
    ddl.dispose()
    engine.dispose()        # pooled connections hold prepared statements for the dropped tables


def _platform_session():
    from app.db.session import set_tenant_context
    s = SessionLocal()
    if RLS_DDL_URL:
        set_tenant_context(s, None, True)
    return s


@pytest.fixture(autouse=True)
def fresh_db():
    from app.core import ratelimit
    ratelimit.reset()
    _rebuild_schema()
    with _platform_session() as db:
        seed_rbac(db)
    yield


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "ensure_configured", lambda: None)
    monkeypatch.setattr(mailer, "send_email", lambda to, subject, body: sent.append((to, subject, body)))
    return sent


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def owner_db():
    """Session that may edit the audit log (needed only to simulate tampering). In RLS mode this is the schema owner,
    because the restricted application role is deliberately unable to do it."""
    if RLS_DDL_URL:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        eng = create_engine(RLS_DDL_URL)
        with sessionmaker(bind=eng, expire_on_commit=False)() as s:
            yield s
        eng.dispose()
    else:
        with _platform_session() as s:
            yield s


@pytest.fixture
def db():
    with _platform_session() as s:
        yield s


@pytest.fixture
def make_org(db):
    def _make(name: str, status=OrgStatus.active, ceiling=None, subscribed=True):
        org = Organization(name=name, contact_email=f"admin@{name.lower()}.example.com", status=status,
                           permission_ceiling=list(ceiling if ceiling is not None else DEFAULT_TENANT_CEILING))
        db.add(org)
        db.flush()
        if subscribed:
            set_subscription(db, org.id, "standard")
        db.commit()
        return org
    return _make


@pytest.fixture
def make_user(db):
    def _make(org, role: str, email: str, password: str = PASSWORD, verified=True):
        user = User(organization_id=org.id if org else None, email=email, full_name=email.split("@")[0].title(),
                    password_hash=hash_password(password), email_verified_at=utcnow() if verified else None)
        db.add(user)
        db.flush()
        r = db.scalar(select(Role).where(Role.name == role, Role.organization_id.is_(None)))
        db.add(UserRole(user_id=user.id, role_id=r.id, organization_id=user.organization_id, assigned_by=user.id))
        db.commit()
        return user
    return _make


@pytest.fixture
def super_admin(db):
    return create_super_admin(db, "root@bheeshma.example.com", PASSWORD)


@pytest.fixture
def login(client):
    def _login(email: str, password: str = PASSWORD, **extra):
        r = client.post("/api/v1/auth/login", json={"email": email, "password": password, **extra})
        return r
    return _login


@pytest.fixture
def auth(login):
    """Return Authorization headers for a user, asserting login succeeds."""
    def _auth(email: str, password: str = PASSWORD):
        r = login(email, password)
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}
    return _auth
