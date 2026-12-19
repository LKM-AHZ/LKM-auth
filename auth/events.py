"""auth 事件入队：User/Profile 快照失效+ 审计事件。
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from auth.bus.topics import (
    RKEY_AUDIT_LOGIN_FAIL,
    RKEY_AUDIT_PERMISSION_CHANGE,
    RKEY_USER_BANNED,
    RKEY_USER_SESSION_REVOKE,
    RKEY_USER_UPDATED,
)
from auth.config import settings
from auth.db.outbox import enqueue_outbox
from auth.db.session import new_session

logger = logging.getLogger("lkm.auth.events")

# 全部用户事件共用的 worker 分发名（consumer handler，见 auth.tasks 注册的同名 fn）。
_EVENT_FN = "invalidate_user_snap"

# 审计事件的 worker 分发名（两个 routing key 复用同一 handler，按 args 里的 action 区分）。
_AUDIT_FN = "record_audit_event"


async def _enqueue_committed(
    routing_key: str, payload: dict[str, Any], *, what: str
) -> None:
    """投递一个 auth 事件：自建业务库会话 + 独立提交（理由见模块 docstring）。

    失败只记日志、不外抛（fail-open）：事件不可达不该把登录/授权这类主流程带崩。
    ``what`` 仅用于日志，便于定位是哪个发射口出的问题。
    """
    if not settings.message_bus_enabled:
        return

    db: AsyncSession | None = None
    try:
        db = await new_session()
        await enqueue_outbox(db, routing_key, payload)
        await db.commit()
    except Exception:
        logger.exception("outbox %s own-tx enqueue 失败（事件未投出）", what)
    finally:
        if db is not None:
            await db.close()


async def notify_user_updated(user_id: uuid.UUID) -> None:
    """常规身份变更（profile 编改/头像/升降级等）→ 投递 ``event.user.updated``。"""
    await _enqueue_committed(
        RKEY_USER_UPDATED, {"fn": _EVENT_FN, "args": [user_id]}, what="user.updated"
    )


async def notify_user_session_revoke(user_id: uuid.UUID) -> None:
    """密码重置/全量会话吊销 → 投递 ``event.user.session_revoke``。"""
    await _enqueue_committed(
        RKEY_USER_SESSION_REVOKE,
        {"fn": _EVENT_FN, "args": [user_id]},
        what="user.session_revoke",
    )


async def notify_user_banned(user_id: uuid.UUID) -> None:
    """账户封禁/自动锁定 → 投递 ``event.user.banned``。

    本发射口的特殊之处不在投递方式（上面已统一为独立提交），而在**调用时机**：触达锁定
    阈值时锁定本身经 ``isolated_update`` 的 savepoint 已提交、而外层请求即将回滚——独立提交
    正是这条路径一开始就需要它的原因，如今成了全模块的统一取法。
    """
    await _enqueue_committed(
        RKEY_USER_BANNED, {"fn": _EVENT_FN, "args": [user_id]}, what="user.banned"
    )


async def notify_audit_permission_change(user_id: uuid.UUID, detail: str) -> None:
    """权限/等级变更审计事件 → ``audit.permission_change``。

    ``detail`` 记清是哪一种变更（如 ``grant_exam_unlock``），供消费侧区分与人工追溯。
    """
    await _enqueue_committed(
        RKEY_AUDIT_PERMISSION_CHANGE,
        {"fn": _AUDIT_FN, "args": [str(user_id), RKEY_AUDIT_PERMISSION_CHANGE, detail]},
        what=RKEY_AUDIT_PERMISSION_CHANGE,
    )


async def notify_audit_login_fail(
    user_id: uuid.UUID | None, reason: str, ip_address: str = ""
) -> None:
    """登录失败审计事件 → ``audit.login_fail``。

    ``user_id`` 可为 None（账号不存在/防御用户枚举的虚拟校验分支）；``reason`` 说明失败形态；
    ``ip_address`` 供撞库来源定位。失败登录必然让外层请求抛 ``BizError`` 并回滚，独立提交
    是这条路径从一开始就必须的（现已是全模块统一取法）。
    """
    detail = f"{reason} ip={ip_address}" if ip_address else reason
    await _enqueue_committed(
        RKEY_AUDIT_LOGIN_FAIL,
        {
            "fn": _AUDIT_FN,
            "args": [
                str(user_id) if user_id is not None else None,
                RKEY_AUDIT_LOGIN_FAIL,
                detail,
            ],
        },
        what=RKEY_AUDIT_LOGIN_FAIL,
    )
