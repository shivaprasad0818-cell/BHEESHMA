"""Alembic environment. The database URL always comes from DATABASE_URL (same as the app); it is never stored in alembic.ini."""
from alembic import context
from sqlalchemy import create_engine

import os

from app.core.config import get_settings
from app.models.models import Base

target_metadata = Base.metadata


def run_migrations_online() -> None:
    # Migrations may run as the table owner (MIGRATION_DATABASE_URL) while the app connects as a restricted role.
    engine = create_engine(os.environ.get("MIGRATION_DATABASE_URL") or get_settings().database_url)
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()
