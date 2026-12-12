"""user id 白名单位图的全量预热
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth import bloom
from auth.db.session import new_auth_session
from auth.models import User

logger = logging.getLogger("lkm.auth.bloom_seed")

_session_factory: Callable[[], Awaitable[AsyncSession]] = new_auth_session

_PAGE = 1000


async def backfill_user_ids() -> int:
    """全量扫描 auth 库 ``users.id`` 写入白名单位图；**完整成功**才打「已预热」门禁标记。

    返回写入的 id 数。幂等（``add`` 只是重写同样的位），可反复跑。扫到 0 个用户不打标记
    （空白名单会把所有人拦掉）；任一页写入不完整也立即停并**不**打标记。
    """
    db = await _session_factory()
    total = 0
    try:
        cursor: uuid.UUID | None = None
        while True:
            stmt = select(User.id).order_by(User.id).limit(_PAGE)
            if cursor is not None:
                stmt = stmt.where(User.id > cursor)
            rows = (await db.execute(stmt)).scalars().all()
            if not rows:
                break
            chunk = [str(uid) for uid in rows]
            written = await bloom.add_many(chunk)
            if written != len(chunk):
                logger.warning(
                    "bloom seed 中断：本页应写 %d 实写 %d，不打 seeded 标记",
                    len(chunk),
                    written,
                )
                return total
            total += len(rows)
            cursor = rows[-1]
            if len(rows) < _PAGE:
                break
    finally:
        await db.close()

    if total == 0:
        logger.warning("bloom seed: users 表为空，跳过标记（避免空白名单误拒）")
        return 0
    if await bloom.mark_seeded():
        logger.info("bloom seed: 已写入 %d 个 user id 并打上 seeded 标记", total)
    else:
        logger.warning(
            "bloom seed: 位图写入 %d 条但打标记失败（Redis 不可用/开关关？）——不生效",
            total,
        )
    return total
