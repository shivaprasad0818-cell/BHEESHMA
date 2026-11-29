"""Create tables, apply RLS (PostgreSQL) and seed RBAC.  Run: python -m app.db.init_db"""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import text

from app.db.seed import seed_rbac
from app.db.session import SessionLocal, engine
from app.models.models import Base


def init() -> None:
    Base.metadata.create_all(engine)
    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:
            conn.execute(text((Path(__file__).parent / "rls.sql").read_text()))
    with SessionLocal() as db:
        seed_rbac(db)


if __name__ == "__main__":
    init()
    print("Database initialised.")
