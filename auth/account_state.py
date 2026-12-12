"""账号状态门禁：锁定判定的**唯一语义**。
"""

from __future__ import annotations

from auth.db.base import now_iso
from auth.models import User


def lock_is_active(user: User) -> bool:
    """账号是否处于生效中的锁定（``locked_until`` 为空视为永久锁定）。"""
    if not user.is_locked:
        return False
    if user.locked_until is None:
        return True
    return user.locked_until > now_iso()


def clear_expired_lock(user: User) -> None:
    """解除**已过期**的临时锁；永久锁（``locked_until`` 为空）不清除。

    只改 ORM 字段，不 flush/commit：调用方（登录门禁）所在事务会把结果落库。
    """
    if not user.is_locked or user.locked_until is None:
        return
    if user.locked_until > now_iso():
        return
    user.is_locked = False
    user.locked_until = None
    user.failed_login_attempts = 0
