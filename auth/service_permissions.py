"""Permission evaluation and grant storage for users and platform accounts.

User roles keep the existing session semantics (``selected_roles`` is validated
as a subset of the authorized closure). Platform roles are deliberately **not**
passed through :func:`role_closure` — it filters unknown roles, and platform
roles never enter ``KNOWN_ROLES``.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from auth.account_state import lock_is_active
from auth.admission import admission_is_active
from auth.db.repository import DbSession
from auth.models import PlatformAccount, RolePermission
from auth.rbac_roles import activated_roles, role_closure
from auth.repository import UserRepository, UserRoleRepository

UNREGISTERED_PLATFORM_ROLE = "platform:member"


async def permissions_of_roles(db: DbSession, roles: Sequence[str]) -> tuple[str, ...]:
    """Return the enabled permission points granted to any of ``roles``."""
    if not roles:
        return ()
    stmt = (
        select(RolePermission.permission)
        .where(
            RolePermission.role_name.in_(tuple(roles)),
            RolePermission.enabled.is_(True),
        )
        .distinct()
    )
    rows = (await db.execute(stmt)).scalars().all()
    return tuple(sorted(set(rows)))


async def resolve_user_permissions(
    db: DbSession,
    *,
    user_id: uuid.UUID,
    selected_roles: tuple[str, ...] | None,
) -> dict[str, object]:
    """Resolve a human user's session permissions.

    Raises:
        ValueError: ``selected_roles`` is not an authorized subset.
    """
    user = await UserRepository(db).get_with_profile(user_id)
    if user is None:
        return {
            "registered": False,
            "status": "missing",
            "roles": (),
            "permissions": (),
            "account_level": None,
        }
    account_level = str(user.account_level)
    if lock_is_active(user) or not admission_is_active(user):
        return {
            "registered": True,
            "status": "disabled",
            "roles": (),
            "permissions": (),
            "account_level": account_level,
        }

    profile = user.profile
    primary_role = profile.role if profile is not None else "member"
    assigned = await UserRoleRepository(db).list_roles(user_id)
    active = activated_roles(account_level, primary_role, assigned, selected_roles)
    valid = tuple(
        role for role in role_closure(active) if role.startswith(f"{account_level}:")
    )
    permissions = await permissions_of_roles(db, valid)
    return {
        "registered": True,
        "status": "active",
        "roles": active,
        "permissions": permissions,
        "account_level": account_level,
    }


async def resolve_platform_account(
    db: DbSession,
    *,
    platform: str,
    platform_user_id: str,
) -> dict[str, object]:
    """Resolve a platform principal; unregistered ids get member permissions."""
    account = (
        (
            await db.execute(
                select(PlatformAccount).where(
                    PlatformAccount.platform == platform,
                    PlatformAccount.platform_user_id == platform_user_id,
                )
            )
        )
        .scalars()
        .first()
    )
    if account is None:
        permissions = await permissions_of_roles(db, (UNREGISTERED_PLATFORM_ROLE,))
        return {
            "registered": False,
            "status": "unregistered",
            "roles": (UNREGISTERED_PLATFORM_ROLE,),
            "permissions": permissions,
            "account_level": None,
        }

    roles = (account.role_name,)
    if account.status != "active":
        return {
            "registered": True,
            "status": account.status,
            "roles": roles,
            "permissions": (),
            "account_level": None,
        }
    permissions = await permissions_of_roles(db, roles)
    return {
        "registered": True,
        "status": "active",
        "roles": roles,
        "permissions": permissions,
        "account_level": None,
    }


async def actor_has_permission(
    db: DbSession, *, actor_id: uuid.UUID, permission: str
) -> bool:
    """Whether a human actor currently holds ``permission`` in an active session."""
    snapshot = await resolve_user_permissions(db, user_id=actor_id, selected_roles=None)
    granted = snapshot.get("permissions")
    return (
        snapshot.get("status") == "active"
        and isinstance(granted, (list, tuple))
        and permission in granted
    )


async def check_role_permission(db: DbSession, *, role: str, permission: str) -> bool:
    """Whether ``role`` currently grants ``permission``."""
    row = (
        await db.execute(
            select(RolePermission.id).where(
                RolePermission.role_name == role,
                RolePermission.permission == permission,
                RolePermission.enabled.is_(True),
            )
        )
    ).first()
    return row is not None


async def set_role_permission(
    db: DbSession, *, role: str, permission: str, enabled: bool
) -> bool:
    """Create or toggle one grant; returns whether the stored state changed."""
    row = (
        (
            await db.execute(
                select(RolePermission).where(
                    RolePermission.role_name == role,
                    RolePermission.permission == permission,
                )
            )
        )
        .scalars()
        .first()
    )
    if row is None:
        db.add(RolePermission(role_name=role, permission=permission, enabled=enabled))
        await db.flush()
        return True
    if bool(row.enabled) == enabled:
        return False
    await db.execute(
        update(RolePermission)
        .where(RolePermission.id == row.id)
        .values(enabled=enabled)
    )
    await db.flush()
    return True


async def import_role_permissions(
    db: DbSession, rows: Sequence[tuple[str, str, bool]]
) -> int:
    """Idempotently insert grant rows; returns the number of new rows."""
    if not rows:
        return 0
    stmt = pg_insert(RolePermission).values(
        [
            {"role_name": role, "permission": permission, "enabled": enabled}
            for role, permission, enabled in rows
        ]
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=[RolePermission.role_name, RolePermission.permission],
        set_={"enabled": stmt.excluded.enabled},
        where=RolePermission.enabled.is_distinct_from(stmt.excluded.enabled),
    )
    result = await db.execute(stmt)
    return max(getattr(result, "rowcount", 0) or 0, 0)
