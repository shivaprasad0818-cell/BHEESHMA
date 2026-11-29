"""Optional database storage for report snapshots (REPORT_STORAGE=db)

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("reports", sa.Column("snapshot_json", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("reports", "snapshot_json")
