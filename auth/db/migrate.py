"""独立迁移入口：Kubernetes auth migrate Job 调用 `python -m auth.db.migrate`。

Job 环境须设置 `LKM_USE_ALEMBIC=true`，并保持 `LKM_MIGRATE_ON_START=true`
（默认值）；auth 应用进程则设 `LKM_MIGRATE_ON_START=false`，只做版本校验。
"""

from auth.config import settings
from auth.db.init import init_auth_db
from auth.db.migration_runner import run_migration_job


def main() -> None:
    if not settings.use_alembic or not settings.migrate_on_start:
        raise RuntimeError(
            "migration entry point requires LKM_USE_ALEMBIC=true "
            "and LKM_MIGRATE_ON_START=true"
        )
    run_migration_job(init_auth_db)


if __name__ == "__main__":
    main()
