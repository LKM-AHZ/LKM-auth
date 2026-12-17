"""OAuth 应用公开资料和业务项目、发布者关联。"""

from alembic import op

revision = "0002_oauth_app_metadata"
down_revision = "0001_auth_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 基线使用当前 metadata.create_all，新库已经有此列；旧库在此补齐。
    op.execute(
        "ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS public_metadata JSON NOT NULL DEFAULT '{}'::json"
    )


def downgrade() -> None:
    op.drop_column("oauth_clients", "public_metadata")
