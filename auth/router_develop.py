"""OAuth 应用资料与 Connect 校验；真实项目和发布者资料经业务服务 HTTP 获取。"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from typing import Any

import httpx
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy.ext.asyncio import AsyncSession

from auth import service_open
from auth.config import settings
from auth.contracts import CurrentUser
from auth.db.session import get_auth_session
from auth.deps import get_current_user
from auth.err import BizError, CommonErr
from auth.secrets import reveal

router = APIRouter(prefix="/develop", tags=["develop"])


def app_info(client: Any) -> dict[str, Any]:
    """桌面 ``WebAuthAppInfo``/``SnDevProject`` 的完整 snake_case 形状。"""
    stamp = client.created_at.isoformat()
    updated = client.updated_at.isoformat()
    identity = str(client.id)
    return {
        "id": identity,
        "slug": client.client_id,
        "name": client.name,
        "description": client.description or "",
        "status": (client.public_metadata or {}).get("status", 0),
        "picture": {"id": str(client.picture_id)} if client.picture_id else None,
        "background": None,
        "verification": (client.public_metadata or {}).get("verification"),
        "links": (client.public_metadata or {}).get("links", {}),
        "project_id": (client.public_metadata or {}).get("project_id"),
        "project": None,
        "resource_identifier": client.website or "",
        "created_at": stamp,
        "updated_at": updated,
        "deleted_at": None,
    }


@router.get("/apps/{slug}")
async def get_app(
    slug: str, db: AsyncSession = Depends(get_auth_session)
) -> dict[str, Any]:
    """公开应用资料（授权页/Connect 同意面板的来源证据）。"""
    client = await service_open.get_client(db, slug)
    return await resolved_app_info(client)


class AppMetadataIn(BaseModel):
    project_id: uuid.UUID | None = None
    publisher_id: uuid.UUID | None = None
    picture_id: uuid.UUID | None = None
    background_id: uuid.UUID | None = None
    links: dict[str, HttpUrl] = Field(default_factory=dict, max_length=20)


def metadata_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=5)


async def resolve_metadata(client: Any, data: dict[str, Any]) -> dict[str, Any]:
    if not any(
        data.get(k)
        for k in ("project_id", "publisher_id", "picture_id", "background_id")
    ):
        return {}
    if not settings.service_http_url:
        raise BizError(
            CommonErr.UNAVAILABLE, "application metadata service is not configured"
        )
    try:
        async with metadata_client() as http:
            response = await http.post(
                settings.service_http_url.rstrip("/")
                + settings.api_prefix
                + "/develop/internal/app-metadata",
                headers={"Authorization": "Bearer " + reveal(settings.auth_http_token)},
                json={
                    **{
                        k: data.get(k)
                        for k in (
                            "project_id",
                            "publisher_id",
                            "picture_id",
                            "background_id",
                        )
                    },
                    "actor_id": str(client.owner_id) if client.owner_id else None,
                },
            )
        if response.status_code in (400, 403, 404, 422):
            raise BizError(
                CommonErr.INVALID_INPUT,
                "invalid application project, publisher or artwork",
            )
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError):
        raise BizError(
            CommonErr.UNAVAILABLE, "application metadata service unavailable"
        ) from None


async def resolved_app_info(client: Any) -> dict[str, Any]:
    data = dict(client.public_metadata or {})
    data["picture_id"] = str(client.picture_id) if client.picture_id else None
    resolved = await resolve_metadata(client, data)
    return {**app_info(client), **resolved}


@router.put("/apps/{slug}/metadata")
async def update_app_metadata(
    slug: str,
    body: AppMetadataIn,
    cur: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    client = await service_open.get_client(db, slug)
    if client.owner_id != cur.id and cur.role != "admin":
        raise BizError(CommonErr.FORBIDDEN)
    data = body.model_dump(mode="json")
    await resolve_metadata(client, data)
    client.picture_id = body.picture_id
    # 普通开发者不能写审核状态/认证标记，且修改资料会清除既有认证。
    client.public_metadata = data
    await db.flush()
    return await resolved_app_info(client)


class AppReviewIn(BaseModel):
    status: int = Field(ge=0, le=3)
    verification: dict[str, Any] | None = None


@router.put("/apps/{slug}/review")
async def review_app(
    slug: str,
    body: AppReviewIn,
    cur: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    if cur.role != "admin":
        raise BizError(CommonErr.FORBIDDEN)
    client = await service_open.get_client(db, slug)
    client.public_metadata = {**(client.public_metadata or {}), **body.model_dump()}
    await db.flush()
    return await resolved_app_info(client)


class ConnectValidateIn(BaseModel):
    challenge: str
    signature: str
    secret_id: str | None = None


@router.post("/connect/{client_id}/validate")
async def validate_connect(
    client_id: str,
    payload: ConnectValidateIn,
    _cur: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """校验 Web App Connect 的 HMAC 签名（``HMAC-SHA256(secret, challenge)`` hex）。"""
    if payload.secret_id and payload.secret_id != client_id:
        raise BizError(CommonErr.INVALID_INPUT, "secret_id mismatch")
    client = await service_open.get_client(db, client_id)
    if not client.secret:
        raise BizError(CommonErr.INVALID_INPUT, "client is public")
    expected = hmac.new(
        client.secret.encode(), payload.challenge.encode(), hashlib.sha256
    ).hexdigest()
    valid = hmac.compare_digest(expected, payload.signature)
    return {"valid": valid, "secret_id": client.client_id if valid else None}
