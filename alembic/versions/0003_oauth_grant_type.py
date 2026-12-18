"""Distinguish OAuth code consent from AppConnect grants."""

from alembic import op

revision = "0003_oauth_grant_type"
down_revision = "0002_oauth_app_metadata"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE oauth_grants ADD COLUMN IF NOT EXISTS grant_type INTEGER NOT NULL DEFAULT 0"
    )


def downgrade() -> None:
    op.drop_column("oauth_grants", "grant_type")
