"""users.base_account_level：跨层级角色分配时保留原账号层级。

Revision ID: 0002_user_base_account_level
Revises: 0001_auth_baseline
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0002_user_base_account_level"
down_revision: str | Sequence[str] | None = "0001_auth_baseline"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS base_account_level VARCHAR(10)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS base_account_level")
