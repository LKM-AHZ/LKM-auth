"""Internal read/write seams for the central permission catalog.

Reads (resolve, catalog, role grants) only require the internal bearer. Writes
require ``actor_id`` and re-check that the actor currently holds
``auth.permission.grant``. The bulk import is an operations-only channel used by
the one-time service migration; it is intentionally actor-less.
"""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.db.session import get_auth_session
from auth.err import BizError, CommonErr
from auth.models import RolePermission
from auth.permissions import ALL_PERMISSIONS, PLATFORM_ROLES
from auth.rbac_roles import KNOWN_ROLES
from auth.router_read import _require_internal_token
from auth.service_permissions import (
    actor_has_permission,
    check_role_permission,
    import_role_permissions,
    resolve_platform_account,
    resolve_user_permissions,
    set_role_permission,
)

router = APIRouter(prefix="/auth/internal", tags=["auth-internal-permissions"])


class _ResolveIn(BaseModel):
    principal_type: Literal["user", "platform_account"]
    user_id: uuid.UUID | None = None
    platform: str | None = None
    platform_user_id: str | None = None
    selected_roles: tuple[str, ...] | None = None


class _CheckRoleIn(BaseModel):
    role: str
    permission: str


class _SetRolePermissionIn(BaseModel):
    actor_id: uuid.UUID
    role: str
    permission: str
    enabled: bool


class _ImportRow(BaseModel):
    role_name: str
    permission: str
    enabled: bool = True


class _ImportIn(BaseModel):
    actor_id: uuid.UUID
    rows: list[_ImportRow]


def _validate_role(role: str) -> None:
    if role not in KNOWN_ROLES and role not in PLATFORM_ROLES:
        raise BizError(CommonErr.INVALID_INPUT, f"Unknown role: {role}")


def _validate_permission(permission: str) -> None:
    if permission not in ALL_PERMISSIONS:
        raise BizError(CommonErr.INVALID_INPUT, f"Unknown permission: {permission}")


@router.post("/authz/resolve")
async def internal_authz_resolve(
    body: _ResolveIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    if body.principal_type == "user":
        if body.user_id is None:
            raise BizError(CommonErr.INVALID_INPUT, "user_id is required")
        try:
            return await resolve_user_permissions(
                db, user_id=body.user_id, selected_roles=body.selected_roles
            )
        except ValueError as exc:
            raise BizError(CommonErr.INVALID_INPUT, str(exc)) from exc
    if not body.platform or not body.platform_user_id:
        raise BizError(
            CommonErr.INVALID_INPUT, "platform and platform_user_id are required"
        )
    return await resolve_platform_account(
        db,
        platform=body.platform,
        platform_user_id=body.platform_user_id,
    )


@router.post("/authz/check-role")
async def internal_authz_check_role(
    body: _CheckRoleIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, bool]:
    allowed = await check_role_permission(
        db, role=body.role, permission=body.permission
    )
    return {"allowed": allowed}


@router.get("/permissions")
async def internal_permission_catalog(
    _auth: None = Depends(_require_internal_token),
) -> dict[str, dict[str, list[str]]]:
    grouped: dict[str, list[str]] = {}
    for permission in sorted(ALL_PERMISSIONS):
        namespace = permission.split(".", 1)[0]
        grouped.setdefault(namespace, []).append(permission)
    return {"namespaces": grouped}


@router.get("/role-permissions")
async def internal_list_role_permissions(
    role: str | None = Query(default=None),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, list[dict[str, object]]]:
    stmt = select(RolePermission).order_by(
        RolePermission.role_name, RolePermission.permission
    )
    if role is not None:
        stmt = stmt.where(RolePermission.role_name == role)
    rows = (await db.execute(stmt)).scalars().all()
    return {
        "rows": [
            {
                "role_name": row.role_name,
                "permission": row.permission,
                "enabled": bool(row.enabled),
            }
            for row in rows
        ]
    }


@router.put("/role-permissions")
async def internal_set_role_permission(
    body: _SetRolePermissionIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, bool]:
    _validate_role(body.role)
    _validate_permission(body.permission)
    allowed = await actor_has_permission(
        db,
        actor_id=body.actor_id,
        permission="auth.permission.grant",
    )
    if not allowed:
        raise BizError(CommonErr.FORBIDDEN)
    changed = await set_role_permission(
        db, role=body.role, permission=body.permission, enabled=body.enabled
    )
    return {"changed": changed}


@router.post("/role-permissions/import")
async def internal_import_role_permissions(
    body: _ImportIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, int]:
    allowed = await actor_has_permission(
        db,
        actor_id=body.actor_id,
        permission="auth.permission.grant",
    )
    if not allowed:
        raise BizError(CommonErr.FORBIDDEN)
    for row in body.rows:
        _validate_role(row.role_name)
        _validate_permission(row.permission)
    imported = await import_role_permissions(
        db,
        [(row.role_name, row.permission, row.enabled) for row in body.rows],
    )
    return {"imported": imported}
