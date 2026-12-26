"""AUTH-owned chat accounts, profiles and bans; accessed over internal HTTP."""

from __future__ import annotations

import datetime
import uuid
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from auth.db.base import now_iso
from auth.models import ChatAccountLink, ChatBan, OnboardingProgress, Profile, User

SEARCH_LIMIT_MAX = 50


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _user_row(row: Any) -> dict[str, Any]:
    return {
        "user_id": row.id,
        "onboarding_completed": bool(row.onboarding_completed),
        "username": row.username,
        "nickname": row.nickname,
        "avatar": row.avatar,
        "role": row.role,
        "account_level": row.account_level,
        "chat_uid": row.chat_uid,
        "bio": row.bio,
        "contact_links": row.contact_links,
        "active_badge": row.active_badge,
        "activated_at": row.activated_at,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


_USER_SELECT = (
    select(
        User.id,
        OnboardingProgress.completed.label("onboarding_completed"),
        User.username,
        User.account_level,
        User.created_at,
        User.updated_at,
        User.activated_at,
        Profile.bio,
        Profile.contact_links,
        Profile.active_badge,
        Profile.nickname,
        Profile.avatar,
        Profile.role,
        ChatAccountLink.chat_uid,
    )
    .outerjoin(OnboardingProgress, OnboardingProgress.user_id == User.id)
    .outerjoin(Profile, Profile.user_id == User.id)
    .outerjoin(ChatAccountLink, ChatAccountLink.user_id == User.id)
)


async def search_users(
    db: AsyncSession, query: str | None, *, limit: int = 20
) -> list[dict[str, Any]]:
    """按用户名或昵称搜索活跃账号。"""
    limit = max(1, min(limit, SEARCH_LIMIT_MAX))
    stmt = _USER_SELECT.where(
        User.is_locked.is_(False), User.admission_status == "active"
    )
    if query:
        pattern = f"%{_escape_like(query.strip())}%"
        stmt = stmt.where(
            or_(
                User.username.ilike(pattern, escape="\\"),
                Profile.nickname.ilike(pattern, escape="\\"),
            )
        )
    rows = (await db.execute(stmt.order_by(User.username).limit(limit))).all()
    return [_user_row(row) for row in rows]


async def profiles_by_chat_uids(
    db: AsyncSession, chat_uids: list[str]
) -> list[dict[str, Any]]:
    """按聊天账号标识批量取得展示资料。"""
    uids = {uid.strip() for uid in chat_uids if uid and uid.strip()}
    if not uids:
        return []
    rows = (
        await db.execute(_USER_SELECT.where(ChatAccountLink.chat_uid.in_(uids)))
    ).all()
    return [_user_row(row) for row in rows]


async def profiles_by_user_ids(
    db: AsyncSession, user_ids: list[uuid.UUID]
) -> list[dict[str, Any]]:
    """按 LKM 账号 id 批量取展示资料（邀请人/举报人名称用）。"""
    ids = {user_id for user_id in user_ids if user_id}
    if not ids:
        return []
    rows = (await db.execute(_USER_SELECT.where(User.id.in_(ids)))).all()
    return [_user_row(row) for row in rows]


async def ensure_chat_account(db: AsyncSession, user_id: uuid.UUID) -> ChatAccountLink:
    user = await db.get(User, user_id, with_for_update=True)
    if user is None or user.is_locked or user.admission_status != "active":
        raise ValueError("Chat account requires an active user")
    link = await db.get(ChatAccountLink, user_id)
    if link is None:
        uid = f"usr{user_id.hex}"
        await db.execute(
            insert(ChatAccountLink)
            .values(user_id=user_id, chat_uid=uid)
            .on_conflict_do_nothing(index_elements=[ChatAccountLink.user_id])
        )
        link = await db.get(ChatAccountLink, user_id)
    if link is None:
        raise RuntimeError("Chat identity allocation failed")
    return link


async def resolve_uids(
    db: AsyncSession, user_ids: list[uuid.UUID]
) -> dict[uuid.UUID, str]:
    """为活跃社区账号分配并返回稳定聊天标识。"""
    ids = {user_id for user_id in user_ids if user_id}
    if not ids:
        return {}
    active = list(
        (
            await db.scalars(
                select(User.id)
                .where(
                    User.id.in_(ids),
                    User.is_locked.is_(False),
                    User.admission_status == "active",
                )
                .order_by(User.id)
            )
        ).all()
    )
    for user_id in active:
        await ensure_chat_account(db, user_id)
    rows = (
        await db.execute(
            select(ChatAccountLink.user_id, ChatAccountLink.chat_uid).where(
                ChatAccountLink.user_id.in_(ids)
            )
        )
    ).all()
    return {row.user_id: row.chat_uid for row in rows}


async def get_active_ban(db: AsyncSession, user_id: uuid.UUID) -> ChatBan | None:
    """当前生效的聊天封禁；已到期/不存在的返回 None。"""
    ban = await db.get(ChatBan, user_id)
    if ban is None:
        return None
    if ban.banned_until is not None and ban.banned_until <= now_iso():
        return None
    return ban


async def set_ban(
    db: AsyncSession,
    user_id: uuid.UUID,
    *,
    until: datetime.datetime | None,
    reason: str,
    created_by: uuid.UUID | None,
) -> ChatBan:
    """写入/覆盖一条聊天封禁（``until is None`` = 永久）。"""
    ban = await db.get(ChatBan, user_id)
    if ban is None:
        ban = ChatBan(
            user_id=user_id,
            banned_until=until,
            reason=reason,
            created_by=created_by,
        )
        db.add(ban)
    else:
        ban.banned_until = until
        ban.reason = reason
        ban.created_by = created_by
    await db.flush()
    return ban


async def clear_ban(db: AsyncSession, user_id: uuid.UUID) -> bool:
    ban = await db.get(ChatBan, user_id)
    if ban is None:
        return False
    await db.delete(ban)
    await db.flush()
    return True


async def list_bans(
    db: AsyncSession, *, offset: int = 0, limit: int = 50
) -> tuple[list[dict[str, Any]], int]:
    """后台封禁列表（含已到期行，便于审计/解封）。"""
    total = int(await db.scalar(select(func.count()).select_from(ChatBan)) or 0)
    rows = (
        await db.execute(
            select(
                ChatBan.user_id,
                ChatBan.banned_until,
                ChatBan.reason,
                ChatBan.created_by,
                ChatBan.created_at,
                User.username,
                Profile.nickname,
            )
            .join(User, User.id == ChatBan.user_id)
            .outerjoin(Profile, Profile.user_id == ChatBan.user_id)
            .order_by(ChatBan.created_at.desc())
            .offset(max(offset, 0))
            .limit(max(1, min(limit, 100)))
        )
    ).all()
    return (
        [
            {
                "user_id": row.user_id,
                "username": row.username,
                "nickname": row.nickname,
                "banned_until": row.banned_until,
                "reason": row.reason,
                "created_by": row.created_by,
                "created_at": row.created_at,
                "active": row.banned_until is None or row.banned_until > now_iso(),
            }
            for row in rows
        ],
        total,
    )
