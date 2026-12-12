"""Current auth schema baseline.

Revision ID: 0001_auth_baseline
Revises:

表结构取当前 auth_metadata；审计表的 TimescaleDB 装配在同一基线中完成。
原独立增量 ``0002_account_profile``（补 ``profiles.contact_links``、修复旧建号脚本写出的
无效 ``admin:admin`` 角色）已折入本基线：新库由 ``create_all`` 直接带出该列且无历史数据，
两条语句均为 no-op；仅「表已由 create_all 建过、再切 alembic 通道」的库才会真正生效。

原 ``0002_user_admission``（``admission_status`` 等 7 列 + 索引）与
``0003_pending_apply_reason``（``pending_registrations.apply_reason``）同样是「只补既存库」
的一次性 ``ALTER ... IF NOT EXISTS``：新库的列由下面的 ``create_all`` 直接带出，故压平时
一并删除，``versions/`` 只留本基线。

2026-11-21 再次压平：``0002_auth_challenges``、``0003_auth_oauth_desktop``、
``0004_tinode_links`` 三张表/列已由 ``auth_metadata`` 的 ``create_all`` 带出，增量文件
一并删除；新库直接 ``upgrade head``，旧库按 README 先 ``stamp 0001_auth_baseline``。

2026-11-28 压平：``0002_auth_qr``（``auth_qr_sessions`` 扫码/设备码登录会话）同样由
``auth_metadata`` 的 ``create_all`` 带出，增量文件已删除，``versions/`` 只留本基线。

2026-12-12 压平：``0002_auth_session_metadata``（会话设备元数据/展示徽章/激活时刻）、
``0003_auth_oauth_client_picture``（OAuth 客户端图标）、``0004_auth_permission_center``
（平台账号与角色授权表）、``0005_chat_account_links``（聊天账号身份表）全部已由
``auth_metadata`` 的 ``create_all`` 带出——这些增量原本就只是给既存库补列/补表的
``IF NOT EXISTS`` 兜底——增量文件一并删除，``versions/`` 只留本基线。
"""

from collections.abc import Sequence

from auth.db.base import auth_metadata
from auth.db.shared_objects import UUID7_FUNCTION_SQL
from auth.register import register_models

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0001_auth_baseline"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

AUDIT_TIMESCALE_SQL = """
DO $$
BEGIN
  BEGIN
    CREATE EXTENSION IF NOT EXISTS timescaledb;
    PERFORM create_hypertable('audit_logs', 'created_at',
      chunk_time_interval => INTERVAL '7 days',
      if_not_exists => TRUE, migrate_data => TRUE);
  EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'audit_logs TimescaleDB 装配跳过：%', SQLERRM;
  END;
END $$;
"""


def upgrade() -> None:
    """Upgrade schema：建出 auth 库全部缺失表（幂等），并补齐既存表的折入增量。"""
    op.execute(UUID7_FUNCTION_SQL)
    register_models()
    if not auth_metadata.tables:
        raise RuntimeError("auth_metadata 为空：auth 模型未注册到 AuthBase，拒绝空盖章")
    auth_metadata.create_all(bind=op.get_bind())
    # create_all 不会修改已存在的表：既存库需补列（新库已由 metadata 带出，IF NOT EXISTS 兜底）。
    op.execute(
        "ALTER TABLE profiles ADD COLUMN IF NOT EXISTS "
        "contact_links JSON NOT NULL DEFAULT '[]'::json"
    )
    # OAuth/sudo：既有库补齐 refresh_tokens 与 auth_challenges 的新列（新库由
    # create_all 带出，这里 IF NOT EXISTS 兜底）。
    for _ddl in (
        "ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS client_id VARCHAR(64)",
        "ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS scopes JSON",
        "ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS sudo_until TIMESTAMPTZ",
        "ALTER TABLE auth_challenges ADD COLUMN IF NOT EXISTS session_hash VARCHAR(64)",
    ):
        op.execute(_ddl)
    # 旧建号脚本写入 admin:admin；RBAC 已没有该角色，导致密码登录后 /me 403。
    # 与 create_all 通道（auth/db/init.py::_create_auth_all）各留一份是有意的：两条通道互不依赖。
    op.execute(
        """
        UPDATE profiles AS p
        SET role = 'super_admin'
        FROM users AS u
        WHERE p.user_id = u.id
          AND u.account_level = 'admin'
          AND p.role = 'admin'
        """
    )
    op.execute(AUDIT_TIMESCALE_SQL)


def downgrade() -> None:
    """Downgrade schema：清空 auth 库本链所辖表。"""
    register_models()
    auth_metadata.drop_all(bind=op.get_bind())
