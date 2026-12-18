"""AUTH 内部 HTTP 读端点（M3 B1.2）：供单体/他进程经 HTTP 跨缝取单用户快照（冻结字段）。

装配：本 router 与业务域名前缀分开、显式带 ``/auth/internal``；**只**承载内部读、不承载任何
浏览器可触的高危面。双形态退役后仅由独立 AUTH 进程（auth.main 显式挂）挂载；app 侧经
``auth.user_http`` 消费同一读契约。

鉴权模型（防新公共 blast surface）——**内部共享 token**（与 files/notify 同类最小摩擦力）：
- 要求 ``Authorization: Bearer {settings.auth_http_token}``。token 未配置（默认空）→ 一律 401
  (fail-closed)，此端点不成为公网面；token 错/缺 → 401。
- 只读缝**冻结字段**，**不透出** email/phone/hashed_password 等 PII/凭证（server 侧仅切
  ``snapshot._fetch_fields_from_db``——与本地 A6 同源，字段面零加宽）。response 信封为内部
  契约（非 ApiResp）：``{"data": <冻结字段 dict|null>, "sv": <int|null>}`` —— 与
  ``auth.user_http`` 的解析完全对齐。

即用即作废 DB 直读权威（不绕 cache、不起 side-effect）：本端点永远从 DB 拉最新快照 + 来源版本，
返回给调用方的既是真值也是可作缓存 CAS 的真实 sv。

会话归属：S5 拆库后 users/profiles 在 **auth 独立库**，故本端点用 ``get_auth_session``（auth 库）
而非业务的 ``get_session``——否则会对业务库不存在的 users 表查询（UndefinedTable）。monolith 与
AUTH 进程都挂本 router，两进程的 ``get_auth_session`` 都指向各自配置的 auth 库。
"""

from __future__ import annotations

import datetime
import secrets
import uuid
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, Query
from sqlalchemy.ext.asyncio import AsyncSession

from auth import auth_sessions as sessions_mod
from auth import snapshot as snap_mod
from auth.config import settings
from auth.db.session import get_auth_session
from auth.err import BizError, CommonErr
from auth.secrets import reveal

router = APIRouter(prefix="/auth/internal", tags=["auth-internal"])


def _require_internal_token(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> None:
    """内部共享令牌鉴权：未配置/缺/错 都 401（fail-closed，此缝不成为公网面）。

    抛 ``BizError`` 而非裸 ``HTTPException``：蓝图 §6.1 要求所有端点经同一全局 handler
    收敛到统一信封（状态码不变；内部调用方只按状态码判成败，不解析 body，见
    ``auth/user_http.py`` 的 ``UserHttpUnavailable`` 契约）。
    """
    token = reveal(settings.auth_http_token)
    if not token:
        raise BizError(CommonErr.UNAUTHORIZED, "internal read not configured")
    if not authorization:
        raise BizError(CommonErr.UNAUTHORIZED, "missing Authorization")
    scheme, _, value = authorization.partition(" ")
    # 比字节而非 str：Authorization 头由 uvicorn 按 latin-1 解码，攻击者带 >=0x80 的字节
    # 会让 str 版 compare_digest 抛 TypeError（"non-ASCII characters is not supported"）
    # → 500 + 栈，反而把这唯一一道门禁变成报错面；字节比较恒安全且语义不变。
    if scheme.lower() != "bearer" or not secrets.compare_digest(
        value.encode("utf-8"), token.encode("utf-8")
    ):
        raise BizError(CommonErr.UNAUTHORIZED, "bad internal token")


@router.get("/users/{user_id}/snapshot")
async def internal_user_snapshot(
    user_id: uuid.UUID,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """经内部缝按 id 拉单用户快照（冻结字段）+ 来源版本 sv。

    返回 ``{"data": <fields|null>, "sv": <int|null>}``；用户不存在 → ``data=None, sv=None``。
    只读冻结字段、零 PII；端点是 authoritative DB 直读（不绕 cache / 不起 seam side-effect），
    真 sv 给调用方做缓存 CAS。
    """
    fields, version = await snap_mod._fetch_fields_from_db(user_id, db)
    return {"data": fields, "sv": version}


@router.get("/users/by-username/{username}/snapshot")
async def internal_user_snapshot_by_username(
    username: str,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """按用户名拉单用户快照；信封与 by-id 端点完全一致（``{"data", "sv"}``）。"""
    fields, version = await snap_mod._fetch_fields_by_username_from_db(username, db)
    return {"data": fields, "sv": version}


def _parse_ids(ids: str) -> list[uuid.UUID]:
    """解析 ``ids=<uuid>,<uuid>``：去重 + 保序（首次出现序）；非法/空/超限即 400（fail-closed）。

    上限用 ``snapshot.BATCH_IDS_MAX``（与业务侧分块同一常量）——超限直接拒，不静默截断：
    截断会让调用方以为全部取到，属静默错答案。去重避免同 id 重复占额度与重复行。
    """
    if len(ids) > (36 + 1) * snap_mod.BATCH_IDS_MAX:
        raise BizError(
            CommonErr.BAD_REQUEST,
            f"too many ids: raw length {len(ids)} exceeds limit",
        )
    raw = [p.strip() for p in ids.split(",")]
    parsed: list[uuid.UUID] = []
    seen: set[uuid.UUID] = set()
    for p in raw:
        if not p:
            continue
        try:
            uid = uuid.UUID(p)
        except ValueError:
            raise BizError(CommonErr.BAD_REQUEST, f"bad user id: {p!r}") from None
        if uid not in seen:
            seen.add(uid)
            parsed.append(uid)
    if not parsed:
        raise BizError(CommonErr.BAD_REQUEST, "ids is empty")
    if len(parsed) > snap_mod.BATCH_IDS_MAX:
        raise BizError(
            CommonErr.BAD_REQUEST,
            f"too many ids: {len(parsed)} > {snap_mod.BATCH_IDS_MAX}",
        )
    return parsed


@router.get("/users/by-ids")
async def internal_users_by_ids(
    ids: str = Query(description="逗号分隔的用户 id，≤BATCH_IDS_MAX 个（自动去重）"),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """经内部缝**一次**拉一批用户快照（M6.5，消跨 AUTH 逐 id HTTP 循环）。

    返回 ``{"items": [{"user_id": <uuid str>, "data": <fields|null>, "sv": <int|null>}, ...]}``
    ——``user_id`` 是 **uuid 字符串**（FastAPI 序列化 ``uuid.UUID`` 即为 str；消费侧
    ``auth.user_http`` 也是按 ``uuid.UUID(str(item["user_id"]))`` 解析的）。
    ——每个**入参 id** 都有一条（权威不存在 → ``data=null``），顺序与去重后的入参一致。只读
    冻结字段、零 PII，与单条端点同源（``_fetch_fields_batch_from_db``：一条 SQL 查多行）。
    """
    parsed = _parse_ids(ids)
    rows = await snap_mod._fetch_fields_batch_from_db(parsed, db)
    return {
        "items": [
            {
                "user_id": uid,
                "data": rows[uid][0] if uid in rows else None,
                "sv": rows[uid][1] if uid in rows else None,
            }
            for uid in parsed
        ]
    }


@router.get("/oauth/grants/{user_id}")
async def internal_oauth_grants(
    user_id: uuid.UUID,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    count: int = Query(default=0, description="非 0 时只回总数"),
    type: int | None = Query(default=None, ge=0, le=1),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """用户 OAuth 授权记录（分页或只取总数）。"""
    from auth import oauth_store as store

    if count:
        return {"count": await store.count_user_grants(db, user_id, app_type=type)}
    rows = await store.list_user_grants(
        db, user_id, offset=offset, limit=limit, app_type=type
    )
    return {
        "rows": rows,
        "count": await store.count_user_grants(db, user_id, app_type=type),
    }


@router.post("/oauth/grants/{user_id}/{client_id}/scopes")
async def internal_oauth_grant_scopes(
    user_id: uuid.UUID,
    client_id: str,
    scopes: list[str] = Body(embed=True),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any] | None:
    """更新授权记录的 scopes；记录不存在回 None。"""
    from auth import oauth_store as store

    return await store.update_grant_scopes(db, user_id, client_id, scopes)


@router.delete("/oauth/grants/{user_id}/{client_id}")
async def internal_oauth_grant_delete(
    user_id: uuid.UUID,
    client_id: str,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """删除一条 OAuth 授权记录。"""
    from auth import oauth_store as store

    return {"deleted": await store.delete_grant(db, user_id, client_id)}


@router.get("/jti-blocked/{jti}")
async def internal_jti_blocked(
    jti: str,
    _auth: None = Depends(_require_internal_token),
) -> dict[str, Any]:
    """单枚 token 的 jti 是否已被吊销（service 后台会话的快速拒绝检查）。"""
    from auth.token_revocation import is_jti_blocked

    return {"blocked": await is_jti_blocked(jti)}


@router.get("/users/snapshots")
async def internal_user_snapshots_list(
    q: str | None = Query(default=None),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    include_pii: bool = Query(default=False),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """后台用户管理列表（内部缝）：``{"items": [...], "total": N}``。

    授权（admin + permission）由 service 侧路由判定后传 ``include_pii``；本端点只做
    auth 库权威读，不自行放行。
    """
    items, total = await snap_mod.list_user_snapshots(
        db, q=q, offset=offset, limit=limit, include_pii=include_pii
    )
    return {
        "items": [
            {
                "id": str(item.id),
                "username": item.username,
                "account_level": item.account_level,
                "is_locked": item.is_locked,
                "created_at": item.created_at.isoformat(),
                "email": item.email,
                "phone": item.phone,
            }
            for item in items
        ],
        "total": total,
    }


@router.get("/users/count-active")
async def internal_active_user_count(
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """注册用户总数（后台数据面板真值）。"""
    return {"count": await snap_mod.count_active_users(db)}


@router.get("/users/count-by-day")
async def internal_user_count_by_day(
    start: datetime.date = Query(description="窗口起点（UTC 日）"),
    days: int = Query(ge=1, le=366),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """按 UTC 日统计注册增量，返回 ``{"counts": {"YYYY-MM-DD": n}}``。"""
    counts = await snap_mod.user_count_by_day(db, start=start, days=days)
    return {"counts": {day.isoformat(): count for day, count in counts.items()}}


# ─────────────────────────── 登录会话 / 设备（auth 库） ───────────────────────────


@router.get("/sessions/{user_id}")
async def internal_sessions_list(
    user_id: uuid.UUID,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    type: int | None = Query(default=None),
    client_id: str | None = Query(default=None),
    include_children: bool = Query(default=True),
    current_hash: str | None = Query(default=None),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """未撤销会话分页：``{"items": [...], "total": N}``。"""
    rows, total = await sessions_mod.list_sessions(
        db,
        user_id,
        offset=offset,
        limit=limit,
        type=type,
        client_id=client_id,
        include_children=include_children,
        current_hash=current_hash,
    )
    return {"items": rows, "total": total}


@router.get("/sessions/{user_id}/{parent_id}/children")
async def internal_session_children(
    user_id: uuid.UUID,
    parent_id: str,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    current_hash: str | None = Query(default=None),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """某个父会话的直接子会话分页。"""
    rows, total = await sessions_mod.list_session_children(
        db,
        user_id,
        parent_id,
        offset=offset,
        limit=limit,
        current_hash=current_hash,
    )
    return {"items": rows, "total": total}


@router.delete("/sessions/{user_id}/{session_id}")
async def internal_session_revoke(
    user_id: uuid.UUID,
    session_id: str,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """撤销单个会话。"""
    return {"revoked": await sessions_mod.revoke_session(db, user_id, session_id)}


@router.post("/sessions/{user_id}/revoke-others")
async def internal_session_revoke_others(
    user_id: uuid.UUID,
    keep_hash: str | None = Body(default=None, embed=True),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """撤销该用户除当前会话外的全部会话。"""
    revoked = await sessions_mod.revoke_other_sessions(
        db, user_id, keep_hash=keep_hash
    )
    return {"revoked": revoked}


@router.get("/sessions/{user_id}/devices")
async def internal_devices_list(
    user_id: uuid.UUID,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    current_hash: str | None = Query(default=None),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """按设备聚合的会话分页。"""
    rows, total = await sessions_mod.list_devices(
        db,
        user_id,
        offset=offset,
        limit=limit,
        current_hash=current_hash,
    )
    return {"items": rows, "total": total}


# 字面量路径必须先于 ``/devices/{device_id}`` 声明，否则会被参数路由吞掉。
@router.post("/sessions/{user_id}/devices/revoke-others")
async def internal_device_revoke_others(
    user_id: uuid.UUID,
    keep_hash: str | None = Body(default=None, embed=True),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """撤销除当前设备外的全部设备。"""
    revoked = await sessions_mod.revoke_other_devices(
        db, user_id, keep_hash=keep_hash
    )
    return {"revoked": revoked}


@router.delete("/sessions/{user_id}/devices/{device_id}")
async def internal_device_revoke(
    user_id: uuid.UUID,
    device_id: str,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """撤销某台设备。"""
    return {"revoked": await sessions_mod.revoke_device(db, user_id, device_id)}


@router.post("/sessions/{user_id}/devices/{device_id}")
async def internal_device_rename(
    user_id: uuid.UUID,
    device_id: str,
    label: str = Body(embed=True),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    """重命名设备。"""
    renamed = await sessions_mod.rename_device(db, user_id, device_id, label)
    return {"renamed": renamed}
