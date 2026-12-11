"""Internal platform-account management (Discord/QQ/webchat principals).

Reads are internal-bearer only. Writes require ``actor_id`` and re-check
``platform.account.manage``; every write is audited.
"""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.db.session import get_auth_session
from auth.err import BizError, CommonErr
from auth.models import PlatformAccount, User
from auth.permissions import PLATFORM_ROLES
from auth.router_read import _require_internal_token
from auth.service_auth import log_audit
from auth.service_permissions import actor_has_permission

router = APIRouter(prefix="/auth/internal", tags=["auth-internal-platform-accounts"])

_MANAGE = "platform.account.manage"
_STATUSES = {"active", "disabled"}


class _CreateIn(BaseModel):
    actor_id: uuid.UUID
    platform: str = Field(min_length=1, max_length=16)
    platform_user_id: str = Field(min_length=1, max_length=128)
    display_name: str | None = Field(default=None, max_length=128)
    role_name: str = "platform:member"
    status: str = "active"
    bound_user_id: uuid.UUID | None = None


class _PatchIn(BaseModel):
    actor_id: uuid.UUID
    display_name: str | None = Field(default=None, max_length=128)
    role_name: str | None = None
    status: str | None = None
    bound_user_id: uuid.UUID | None = None


def _serialize(account: PlatformAccount) -> dict[str, object]:
    return {
        "id": str(account.id),
        "platform": account.platform,
        "platform_user_id": account.platform_user_id,
        "display_name": account.display_name,
        "role_name": account.role_name,
        "status": account.status,
        "bound_user_id": (
            str(account.bound_user_id) if account.bound_user_id else None
        ),
        "created_by": str(account.created_by) if account.created_by else None,
        "created_at": account.created_at.isoformat(),
        "updated_at": account.updated_at.isoformat(),
    }


def _validate_role(role: str) -> None:
    if role not in PLATFORM_ROLES:
        raise BizError(CommonErr.INVALID_INPUT, f"Unknown platform role: {role}")


def _validate_status(status: str) -> None:
    if status not in _STATUSES:
        raise BizError(CommonErr.INVALID_INPUT, f"Unknown status: {status}")


async def _require_actor(db: AsyncSession, actor_id: uuid.UUID) -> None:
    allowed = await actor_has_permission(db, actor_id=actor_id, permission=_MANAGE)
    if not allowed:
        raise BizError(CommonErr.FORBIDDEN)


async def _require_user(db: AsyncSession, user_id: uuid.UUID) -> None:
    exists = (
        await db.execute(select(User.id).where(User.id == user_id))
    ).first()
    if exists is None:
        raise BizError(CommonErr.INVALID_INPUT, "bound user does not exist")


async def _find(db: AsyncSession, account_id: uuid.UUID) -> PlatformAccount:
    account = await db.get(PlatformAccount, account_id)
    if account is None:
        raise BizError(CommonErr.NOT_FOUND)
    return account


async def _audit(
    db: AsyncSession, actor_id: uuid.UUID, action: str, **detail: object
) -> None:
    await log_audit(
        db,
        actor_id,
        action,
        detail=json.dumps(detail, ensure_ascii=False, default=str),
    )


@router.get("/platform-accounts")
async def list_platform_accounts(
    platform: str | None = Query(default=None),
    role: str | None = Query(default=None),
    q: str | None = Query(default=None),
    status: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    conditions = []
    if platform is not None:
        conditions.append(PlatformAccount.platform == platform)
    if role is not None:
        conditions.append(PlatformAccount.role_name == role)
    if status is not None:
        conditions.append(PlatformAccount.status == status)
    if q:
        pattern = f"%{q}%"
        conditions.append(
            or_(
                PlatformAccount.platform_user_id.ilike(pattern),
                PlatformAccount.display_name.ilike(pattern),
            )
        )

    count_stmt = select(func.count()).select_from(PlatformAccount)
    stmt = select(PlatformAccount).order_by(
        PlatformAccount.created_at.desc(), PlatformAccount.id
    )
    for condition in conditions:
        count_stmt = count_stmt.where(condition)
        stmt = stmt.where(condition)
    total = (await db.execute(count_stmt)).scalar_one()
    rows = (
        (
            await db.execute(
                stmt.offset((page - 1) * page_size).limit(page_size)
            )
        )
        .scalars()
        .all()
    )
    return {"rows": [_serialize(row) for row in rows], "total": total}


@router.post("/platform-accounts")
async def create_platform_account(
    body: _CreateIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    await _require_actor(db, body.actor_id)
    _validate_role(body.role_name)
    _validate_status(body.status)
    if body.bound_user_id is not None:
        await _require_user(db, body.bound_user_id)

    existing = (
        await db.execute(
            select(PlatformAccount.id).where(
                PlatformAccount.platform == body.platform,
                PlatformAccount.platform_user_id == body.platform_user_id,
            )
        )
    ).first()
    if existing is not None:
        raise BizError(CommonErr.CONFLICT)

    account = PlatformAccount(
        platform=body.platform,
        platform_user_id=body.platform_user_id,
        display_name=body.display_name,
        role_name=body.role_name,
        status=body.status,
        bound_user_id=body.bound_user_id,
        created_by=body.actor_id,
    )
    db.add(account)
    await db.flush()
    await _audit(
        db,
        body.actor_id,
        "platform_account.create",
        account_id=str(account.id),
        platform=account.platform,
        platform_user_id=account.platform_user_id,
        role_name=account.role_name,
    )
    return _serialize(account)


@router.patch("/platform-accounts/{account_id}")
async def update_platform_account(
    account_id: uuid.UUID,
    body: _PatchIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    await _require_actor(db, body.actor_id)
    account = await _find(db, account_id)
    changes = body.model_dump(exclude_unset=True)
    changes.pop("actor_id", None)

    if "role_name" in changes:
        if changes["role_name"] is None:
            raise BizError(CommonErr.INVALID_INPUT, "role_name cannot be null")
        _validate_role(changes["role_name"])
    if "status" in changes:
        if changes["status"] is None:
            raise BizError(CommonErr.INVALID_INPUT, "status cannot be null")
        _validate_status(changes["status"])
    if changes.get("bound_user_id") is not None:
        await _require_user(db, changes["bound_user_id"])

    before = {
        "display_name": account.display_name,
        "role_name": account.role_name,
        "status": account.status,
        "bound_user_id": str(account.bound_user_id)
        if account.bound_user_id
        else None,
    }
    for field, value in changes.items():
        setattr(account, field, value)
    await db.flush()
    await _audit(
        db,
        body.actor_id,
        "platform_account.update",
        account_id=str(account.id),
        before=before,
        changes={key: str(value) for key, value in changes.items()},
    )
    return _serialize(account)


@router.delete("/platform-accounts/{account_id}")
async def delete_platform_account(
    account_id: uuid.UUID,
    actor_id: uuid.UUID = Query(...),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, bool]:
    await _require_actor(db, actor_id)
    account = await _find(db, account_id)
    await db.delete(account)
    await db.flush()
    await _audit(
        db,
        actor_id,
        "platform_account.delete",
        account_id=str(account_id),
    )
    return {"deleted": True}
