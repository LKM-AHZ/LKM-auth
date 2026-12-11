"""权限中心：平台账号与角色授权表

Revision ID: 0004_auth_permission_center
Revises: 0003_auth_oauth_client_picture
Create Date: 2026-12-10

新库由 ``create_all`` 直接带出；本迁移用 ``IF NOT EXISTS`` 补齐既存库，
离线 ``--sql`` 体检不连库。主键默认沿用 ``public.uuid_generate_v7()``，
与 ORM 的 ``UUIDPrimaryKeyMixin`` 保持一致。
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004_auth_permission_center"
down_revision: str | Sequence[str] | None = "0003_auth_oauth_client_picture"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS platform_accounts (
            id UUID PRIMARY KEY DEFAULT public.uuid_generate_v7(),
            platform VARCHAR(16) NOT NULL,
            platform_user_id VARCHAR(128) NOT NULL,
            display_name VARCHAR(128),
            role_name VARCHAR(40) NOT NULL DEFAULT 'platform:member',
            status VARCHAR(16) NOT NULL DEFAULT 'active',
            bound_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
            created_by UUID,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            CONSTRAINT uq_platform_accounts_platform_user
                UNIQUE (platform, platform_user_id)
        )
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_platform_accounts_bound_user_id
        ON platform_accounts (bound_user_id)
        """
    )
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS role_permissions (
            id UUID PRIMARY KEY DEFAULT public.uuid_generate_v7(),
            role_name VARCHAR(40) NOT NULL,
            permission VARCHAR(80) NOT NULL,
            enabled BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            CONSTRAINT uq_role_permissions_role_permission
                UNIQUE (role_name, permission)
        )
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS role_permissions")
    op.execute("DROP TABLE IF EXISTS platform_accounts")
