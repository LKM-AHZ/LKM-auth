"""Rename chat identity ownership while preserving the legacy read/write view.

Revision ID: 0005_chat_account_links
Revises: 0004_auth_permission_center
"""

from alembic import op
from auth.db.chat_accounts import CHAT_ACCOUNT_RENAME_SQL, CHAT_ACCOUNT_VIEW_SQL

revision = "0005_chat_account_links"
down_revision = "0004_auth_permission_center"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(CHAT_ACCOUNT_RENAME_SQL)
    # Simple PostgreSQL view remains updatable for the rollback bridge. Drop only
    # after the Tinode rollback window; no identity ids or columns are rewritten.
    op.execute(CHAT_ACCOUNT_VIEW_SQL)


def downgrade() -> None:
    op.execute("DROP VIEW IF EXISTS tinode_links")
    op.rename_table("chat_account_links", "tinode_links")
