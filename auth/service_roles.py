"""用户与角色的多对多分配（auth 域权威写面）。"""

import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import or_, select, union, update

from auth import events
from auth.db.repository import DbSession
from auth.err import BizError, CommonErr
from auth.models import Profile, User, UserRole
from auth.rbac_roles import (
    KNOWN_ROLES,
    SSD_CONSTRAINTS,
    authorized_roles,
    composite_role,
    role_closure,
    satisfies_constraints,
)
from auth.repository import UserRoleRepository
from auth.service_permissions import permissions_of_roles

_LEVELS: tuple[str, ...] = ("local", "normal", "admin")


async def permissions_for_roles(
    db: DbSession, roles: Sequence[str]
) -> frozenset[str]:
    """角色集合（含继承闭包）当前启用的权限点并集。"""
    return frozenset(await permissions_of_roles(db, role_closure(tuple(roles))))


async def role_grant_permissions(db: DbSession, role_name: str) -> frozenset[str]:
    """分配该角色会授予的权限点（含继承）。"""
    return await permissions_for_roles(db, (role_name,))


async def user_role_permissions(
    db: DbSession, user_id: uuid.UUID
) -> frozenset[str] | None:
    """用户全部已授角色（含休眠前缀）+ 当前主角色的权限点并集；用户不存在返回 None。"""
    row = (
        await db.execute(
            select(User.account_level, Profile.role)
            .outerjoin(Profile, Profile.user_id == User.id)
            .where(User.id == user_id)
        )
    ).first()
    if row is None:
        return None
    level, primary = str(row[0]), row[1] or "member"
    direct = await UserRoleRepository(db).list_roles(user_id)
    roles = {
        *role_closure(direct),
        *role_closure((composite_role(level, primary),)),
    }
    return frozenset(await permissions_of_roles(db, tuple(sorted(roles))))


async def list_user_roles(db: DbSession, user_id: uuid.UUID) -> tuple[str, ...]:
    row = (
        await db.execute(
            select(User.account_level, Profile.role)
            .outerjoin(Profile, Profile.user_id == User.id)
            .where(User.id == user_id)
        )
    ).first()
    if row is None:
        raise BizError(CommonErr.NOT_FOUND)
    direct = await UserRoleRepository(db).list_roles(user_id)
    primary = composite_role(str(row[0]), row[1] or "member")
    # 直接角色全量返回（含休眠前缀），管理员才能看到并撤销跨层级分配留下的角色。
    return tuple(sorted({primary, *direct}))


async def list_users_for_role(
    db: DbSession, role_name: str, *, limit: int = 100, offset: int = 0
) -> list[uuid.UUID]:
    """角色成员审查：合并基础角色与显式 UA 分配。"""
    if role_name not in KNOWN_ROLES:
        raise BizError(CommonErr.INVALID_INPUT, "Unknown role")
    level = role_name.split(":", 1)[0]
    # A senior assignment also authorizes every junior role in the hierarchy.
    seniors = tuple(role for role in KNOWN_ROLES if role_name in role_closure((role,)))
    senior_names = tuple(role.split(":", 1)[1] for role in seniors)
    primary_match = Profile.role.in_(senior_names)
    if "member" in senior_names:
        primary_match = or_(primary_match, Profile.user_id.is_(None))
    assigned = (
        select(UserRole.user_id)
        .join(User, User.id == UserRole.user_id)
        .where(UserRole.role_name.in_(seniors), User.account_level == level)
    )
    primary = (
        select(User.id)
        .outerjoin(Profile, Profile.user_id == User.id)
        .where(
            User.account_level == level,
            primary_match,
        )
    )
    members = union(primary, assigned).subquery()
    stmt = select(members.c.id).order_by(members.c.id).limit(limit).offset(offset)
    return list((await db.scalars(stmt)).all())


def _has_active_role(
    account_level: str, primary_role: str, remaining: Sequence[str]
) -> bool:
    return composite_role(account_level, primary_role) in KNOWN_ROLES or any(
        role.startswith(f"{account_level}:") for role in remaining
    )


def _fallback_level(
    primary_role: str, remaining: Sequence[str], base_level: str | None
) -> str:
    """撤销最后一个当前层级角色后回到哪一层：优先记录的原层级，其次按主角色推断。"""
    if base_level in _LEVELS:
        return str(base_level)
    for prefix in _LEVELS:
        if composite_role(prefix, primary_role) in KNOWN_ROLES:
            return prefix
    prefixes = sorted({role.split(":", 1)[0] for role in remaining if ":" in role})
    for prefix in _LEVELS:
        if prefix in prefixes:
            return prefix
    return "normal"


async def set_user_role(
    db: DbSession, user_id: uuid.UUID, role_name: str, *, assigned: bool
) -> bool:
    """原子增删附加角色；变更后撤销现有会话，防角色集继续沿用。

    不要求角色前缀与用户 account_level 同前缀：分配跨层级角色时 account_level 自动
    跟随角色前缀（原层级记入 ``base_account_level``）；撤销当前层级最后一个角色后回退。
    """
    if role_name not in KNOWN_ROLES:
        raise BizError(CommonErr.INVALID_INPUT, "Unknown role")
    row = (
        await db.execute(
            select(User.account_level, Profile.role, User.base_account_level)
            .outerjoin(Profile, Profile.user_id == User.id)
            .where(User.id == user_id)
            .with_for_update(of=User)
        )
    ).first()
    if row is None:
        raise BizError(CommonErr.NOT_FOUND)
    account_level = str(row[0])
    primary = row[1] or "member"
    base_level = row[2]
    if role_name == composite_role(account_level, primary):
        if assigned:
            return False
        raise BizError(CommonErr.INVALID_INPUT, "Primary role cannot be revoked")

    repo = UserRoleRepository(db)
    current = await repo.list_roles(user_id)
    new_level: str = account_level
    new_base: str | None = base_level
    prefix = role_name.split(":", 1)[0]
    if assigned:
        # 跨层级分配时按目标层级校验 SSD（原层级角色在该层级下休眠）。
        proposed = authorized_roles(prefix, primary, [*current, role_name])
        if not satisfies_constraints(proposed, SSD_CONSTRAINTS):
            raise BizError(CommonErr.INVALID_INPUT, "Role assignment violates SSD")
        if prefix != account_level:
            if new_base is None:
                new_base = account_level
            new_level = prefix
    elif prefix == account_level and not _has_active_role(
        account_level, primary, [r for r in current if r != role_name]
    ):
        remaining = [r for r in current if r != role_name]
        new_level = _fallback_level(primary, remaining, base_level)
        new_base = None

    changed = (
        await repo.add(user_id, role_name)
        if assigned
        else await repo.remove(user_id, role_name)
    )
    if changed:
        values: dict[str, Any] = {"token_version": User.token_version + 1}
        if new_level != account_level:
            values["account_level"] = new_level
        if new_base != base_level:
            values["base_account_level"] = new_base
        await db.execute(update(User).where(User.id == user_id).values(**values))
        await events.notify_user_updated(user_id)
        await events.notify_audit_permission_change(
            user_id, f"{'assign' if assigned else 'revoke'}:{role_name}"
        )
    return changed
