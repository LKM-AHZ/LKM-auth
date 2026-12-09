"""AUTH 内部授权/升权/验密/审计 写缝（M3.B S2）：供业务进程经 HTTP 把“升权/升格/凭证校验/审计”交给 auth 权威。

定位：auth 拆独立库后，业务进程不会再本地动 users/profiles；一切**身份状态的变更**（解锁考试、
纳入成员）与**凭证校验**（blog git_http 等需要验密）都收口到 auth。本 router 只挂 ``/auth/internal``，
与 router_read 共用同一内部 Bearer 共享令牌（未配置即 fail-closed 401，不成公网面），并操作 auth 侧
自持库会话——S5 拆库后统一走 ``get_auth_session``（auth 库），不再用业务 ``get_session``。

装配：由 ``auth.main._AUTH_ROUTERS`` 挂载（双形态退役后 monolith 不再挂 auth 路由）。
跨库语义在 Phase 4 接线：业务 → 内部 client → 打到 auth 内部端点，由 auth 进程落库并发 user 事件失效。

写缝语义（Phase 4 消费）：升权只单向提升不降级、有改才 bump token_version；auth 自己的事务内 commit。
返回内部信封（非 ApiResp）：grant → ``{"changed": 0|1}``；
verify-password → ``{"ok": bool, "user_id": str|null, "username": str|null}``；
audit → ``{"ok": true}``。

审计为什么也在这里：``audit_logs`` 属 ``AuthBase``（auth 独立库），业务会话写它必然
``UndefinedTable``。业务域的审核/删除审计只能经本缝落到 auth 权威库，不能像旧
``app/modules/admin/content_router.py`` 那样把业务 ``get_session`` 塞给 ``log_audit``。
"""

from __future__ import annotations

import datetime
import logging
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.config import settings
from auth.db.session import get_auth_session
from auth.err import BizError, CommonErr
from auth.models import User
from auth.router_read import _require_internal_token
from auth.security import dummy_verify, verifypwd
from auth.service_admission import (
    count_admission_users,
    decide_admission,
    list_admission_users,
)
from auth.service_auth import log_audit
from auth.service_authz import (
    authorize_user,
    grant_exam_unlock,
    grant_incubation,
)
from auth.service_verify import (
    create_email_verification,
    create_phone_verification,
)

router = APIRouter(prefix="/auth/internal", tags=["auth-internal"])

logger = logging.getLogger(__name__)


class _AuthzIn(BaseModel):
    user_id: uuid.UUID
    expect_token_version: int
    iat_ts: int | float | None  # JWT iat(秒)；显式传 None 才跳过改密撤销检查
    require_admin: bool = False  # 后台：要求 account_level == admin
    # 单枚 token 的 jti（admin 单设备登出用）。可选：缺省不做 jti 撤销判定——前台/旧调用方
    # 仍有 token_version 兜底；后台路径（app/modules/admin/deps）必传。
    jti: str | None = None
    selected_roles: tuple[str, ...] | None = None


class _GrantIn(BaseModel):
    kind: Literal["exam_unlock", "incubation"]
    user_id: uuid.UUID
    # 仅 kind=exam_unlock 用到：考试解锁目标 level/role（可空，空则该侧不升）
    unlock_level: str | None = None
    unlock_role: str | None = None


class _VerifyPasswordIn(BaseModel):
    username: str
    password: str


class _AuditIn(BaseModel):
    """内部审计写缝入参。

    ``user_id`` 的语义由调用方定义（业务审核决定里用**操作者**，管理员删内容沿用
    “被删内容作者 + detail 记 admin”）。这里不做语义裁决，只保证落库字段合法。
    """

    user_id: uuid.UUID | None = None
    action: str = Field(min_length=1, max_length=200)
    detail: str | None = None
    ip_address: str | None = Field(default=None, max_length=45)


@router.post("/authz")
async def internal_authz(
    body: _AuthzIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    """auth 权威裁决：会话是否存活 + 返回当前等级和激活角色。返回内部信封：

    ``{"ok": bool, "cause": str|null, "account_level": str|null,
    "role": str|null, "active_roles": list[str]}``。
    消费方（monolith deps seam）据 ok/cause 抛对应 BizError 并重建 CurrentUser。
    """
    return await authorize_user(
        db,
        user_id=body.user_id,
        expect_token_version=body.expect_token_version,
        iat_ts=body.iat_ts,
        require_admin=body.require_admin,
        jti=body.jti,
        selected_roles=body.selected_roles,
    )


@router.post("/grant")
async def internal_grant(
    body: _GrantIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, int]:
    """按 kind 执行 auth 侧单向升权（解锁考试 / 纳入成员）。返回 ``{"changed": 0|1}``。

    auth 官方写面委托点：grant_* 原语在 get_session 注入的事务内执行并随之 commit；真实升权会
    bump token_version 并入队 user.updated —— 消费侧随后拉到的快照为已升权新值、旧令牌已失效。
    """
    if body.kind == "incubation":
        # incubation 只按 user_id 升权：带了 unlock_* 说明调用方拼错了 payload，
        # 静默丢弃会让它拿到「成功」的 changed 却什么都没升
        if body.unlock_level is not None or body.unlock_role is not None:
            raise BizError(
                CommonErr.INVALID_INPUT,
                "unlock_level/unlock_role not allowed for incubation",
            )
        changed = await grant_incubation(db, body.user_id)
    else:  # kind == "exam_unlock"
        if body.unlock_level is None and body.unlock_role is None:
            raise BizError(
                CommonErr.INVALID_INPUT,
                "exam_unlock requires unlock_level and/or unlock_role",
            )
        changed = await grant_exam_unlock(
            db,
            body.user_id,
            unlock_level=body.unlock_level,
            unlock_role=body.unlock_role,
        )
    return {"changed": changed}


@router.post("/verify-password")
async def internal_verify_password(
    body: _VerifyPasswordIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    """校验用户名+密码（凭证例外路径，如 blog/git_http）。返回 ``{"ok", "user_id", "username"}``。

    只读校验：不锁用户、不产生审计。仅当用户存在且凭据匹配返回 true，并一并回身份
    ``user_id``/``username``——调用方（blog git push 的属主判定）需拿 id 与 ``series.owner_id``
    比对，而身份读缝 ``auth.snapshot`` 刻意不含凭证列、走不了那条路。``ok=false`` 时两者为 null。
    """
    user = (
        (await db.execute(select(User).where(User.username == body.username)))
        .scalars()
        .first()
    )
    if not (user and user.hashed_password):
        await dummy_verify()
        return {"ok": False, "user_id": None, "username": None}
    ok = True
    try:
        ok = await verifypwd(body.password, str(user.hashed_password))
    except Exception:
        logger.exception(
            "verifypwd raised exception for user_id=%s (possible corrupted hash)",
            user.id,
        )
        ok = False
    if not ok:
        return {"ok": False, "user_id": None, "username": None}
    return {"ok": True, "user_id": str(user.id), "username": user.username}


@router.get("/admin-ids")
async def internal_admin_ids(
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, list[str]]:
    """列出 ``account_level=admin`` 的用户 id（每日待办摘要的收件人）。

    业务库没有 users 表，管理员名单只能在 auth 权威侧取；返回 id 即可，零 PII。
    按 id 排序保证同一批收件人顺序稳定（通知去重/重放可复现）。
    """
    rows = (
        (
            await db.execute(
                select(User.id).where(User.account_level == "admin").order_by(User.id)
            )
        )
        .scalars()
        .all()
    )
    return {"ids": [str(user_id) for user_id in rows]}


@router.post("/audit")
async def internal_audit(
    body: _AuditIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, bool]:
    """内部审计写缝：业务进程把审核决定/管理员删除等审计落到 auth 权威库。

    为什么需要这条缝：``audit_logs`` 是 ``AuthBase`` 表（auth 独立库），业务进程的
    ``get_session`` 看不到它（拆库后必 ``UndefinedTable``）。业务域只经
    ``core.ports.audit.record_audit`` → 本端点写审计，不直连 auth 库。

    commit 由 ``get_auth_session`` 在请求末完成；**fail-closed**：写失败即 5xx，调用方
    的业务事务必须随之回滚（宁可这次审核/删除不生效，也不留下“做了但没审计”的记录）。

    已知取舍：拆库模式下本端点在业务事务 commit **之前**提交，若业务随后回滚，会留下一条
    “曾尝试”的审计（detail 带目标与决定）。这是跨库无分布式事务的必然结果，方向是**多记**
    而不是漏记；需要严格一致时再上 outbox。
    """
    await log_audit(
        db,
        body.user_id,
        body.action,
        detail=body.detail,
        ip_address=body.ip_address,
    )
    return {"ok": True}


class _AdmissionDecisionIn(BaseModel):
    action: Literal["approve", "reject"]
    reviewer_id: uuid.UUID
    reason: str | None = Field(default=None, max_length=500)


@router.get("/admission")
async def internal_admission_list(
    status: str = Query(default="pending"),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, list[dict[str, object]]]:
    """按准入状态列用户（pending/rejected/active），供后台审核页读。

    内部缝：含 email，仅供业务进程的服务端调用，不暴露公网。
    """
    return {"items": await list_admission_users(db, status)}


@router.get("/dev-code")
async def internal_dev_code(
    contact: str = Query(min_length=3, max_length=200),
    channel: Literal["email", "phone"] = Query(...),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, str]:
    """dev 专用：为 register 用途铸造一个新验证码并返回明文（金路径脚本用）。

    默认关闭，仅 dev/local/test 可开（Settings 启动校验拒绝生产）；验证码仍只以哈希
    落库，明文只出现在本次内部响应里，不写日志、不落盘。
    """
    if not settings.dev_code_sink:
        raise BizError(CommonErr.NOT_FOUND)
    # 与注册侧 _normalize_email 对齐（邮箱小写、去空白）；否则 pending.email 与验证记录
    # 大小写不一致，verify 时 hash 对不上。
    normalized = contact.strip().lower() if channel == "email" else contact.strip()
    if channel == "email":
        code, _ = await create_email_verification(db, normalized, "register")
    else:
        code, _ = await create_phone_verification(db, normalized, "register")
    return {"code": code}


@router.get("/admission/count")
async def internal_admission_count(
    status: str = Query(default="pending"),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, int]:
    """按准入状态计数（后台角标 / 待办聚合，不拉行）。"""
    return {"count": await count_admission_users(db, status)}


@router.post("/admission/{user_id}")
async def internal_admission_decide(
    user_id: uuid.UUID,
    body: _AdmissionDecisionIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    """approve/reject 一个待审账号；reject 同时撤销其全部会话。"""
    return await decide_admission(
        db,
        user_id=user_id,
        action=body.action,
        reviewer_id=body.reviewer_id,
        reason=body.reason,
    )


# ───────────────────── 业务侧跨仓调用的其余内部能力 ─────────────────────
# service 的 app.ports_http 只走网络：下列端点是把 auth 权威写/读能力暴露给业务进程
# 的唯一通道（凭证、演示用户、展示资料、聊天身份、user_dim ETL）。


class _DemoUserIn(BaseModel):
    username: str
    nickname: str
    email: str | None = None
    account_level: str = "local"


@router.post("/demo-user")
async def internal_demo_user(
    body: _DemoUserIn,
    _auth: None = Depends(_require_internal_token),
) -> dict[str, str]:
    """幂等确保演示用户存在（自开 auth 会话独立提交），返回其 uuid。"""
    from auth import seed_users

    uid = await seed_users.ensure_demo_user(
        username=body.username,
        nickname=body.nickname,
        email=body.email,
        account_level=body.account_level,
    )
    return {"user_id": str(uid)}


class _PwdHashIn(BaseModel):
    plain: str


class _PwdVerifyIn(BaseModel):
    plain: str
    hashed: str


@router.post("/pwd/hash")
async def internal_pwd_hash(
    body: _PwdHashIn, _auth: None = Depends(_require_internal_token)
) -> dict[str, str]:
    from auth.security import hashpwd

    return {"hashed": await hashpwd(body.plain)}


@router.post("/pwd/verify")
async def internal_pwd_verify(
    body: _PwdVerifyIn, _auth: None = Depends(_require_internal_token)
) -> dict[str, bool]:
    return {"match": await verifypwd(body.plain, body.hashed)}


class _BadgeIn(BaseModel):
    badge: dict[str, Any] | None = None


@router.post("/profile/{user_id}/badge")
async def internal_profile_badge(
    user_id: uuid.UUID,
    body: _BadgeIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, bool]:
    from auth.profile_store import set_active_badge

    return {"updated": await set_active_badge(db, user_id, body.badge)}


@router.post("/profile/{user_id}/activate")
async def internal_profile_activate(
    user_id: uuid.UUID,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, str | None]:
    from auth.profile_store import activate_account

    at = await activate_account(db, user_id)
    return {"activated_at": at.isoformat() if at else None}


def _parse_uuid_list(raw: str) -> list[uuid.UUID]:
    return [uuid.UUID(p) for p in raw.split(",") if p.strip()]


@router.get("/chat/users/search")
async def internal_chat_search(
    q: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=50),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, list[dict[str, Any]]]:
    from auth import chat_identity

    return {"rows": await chat_identity.search_users(db, q, limit=limit)}


@router.get("/chat/profiles/by-tinode-uids")
async def internal_chat_profiles_by_tinode_uids(
    uids: list[str] = Query(default=[]),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, list[dict[str, Any]]]:
    from auth import chat_identity

    return {"rows": await chat_identity.profiles_by_tinode_uids(db, uids)}


@router.get("/chat/profiles/by-user-ids")
async def internal_chat_profiles_by_user_ids(
    ids: str = Query(default=""),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, list[dict[str, Any]]]:
    from auth import chat_identity

    return {"rows": await chat_identity.profiles_by_user_ids(db, _parse_uuid_list(ids))}


@router.get("/chat/resolve-uids")
async def internal_chat_resolve_uids(
    ids: str = Query(default=""),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, dict[str, str]]:
    from auth import chat_identity

    mapping = await chat_identity.resolve_uids(db, _parse_uuid_list(ids))
    return {"uids": {str(uid): value for uid, value in mapping.items()}}


def _ban_json(ban: Any) -> dict[str, Any] | None:
    if ban is None:
        return None
    return {
        "user_id": str(ban.user_id),
        "banned_until": ban.banned_until.isoformat() if ban.banned_until else None,
        "reason": ban.reason,
        "created_by": str(ban.created_by) if ban.created_by else None,
        "created_at": ban.created_at.isoformat() if ban.created_at else None,
    }


@router.get("/chat/bans/{user_id}")
async def internal_chat_ban_get(
    user_id: uuid.UUID,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    from auth import chat_identity

    return {"ban": _ban_json(await chat_identity.get_active_ban(db, user_id))}


class _BanIn(BaseModel):
    until: str | None = None
    reason: str = ""
    created_by: uuid.UUID | None = None


@router.post("/chat/bans/{user_id}")
async def internal_chat_ban_set(
    user_id: uuid.UUID,
    body: _BanIn,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    from auth import chat_identity

    until = datetime.datetime.fromisoformat(body.until) if body.until else None
    ban = await chat_identity.set_ban(
        db,
        user_id,
        until=until,
        reason=body.reason,
        created_by=body.created_by,
    )
    return {"ban": _ban_json(ban)}


@router.delete("/chat/bans/{user_id}")
async def internal_chat_ban_clear(
    user_id: uuid.UUID,
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, bool]:
    from auth import chat_identity

    return {"cleared": await chat_identity.clear_ban(db, user_id)}


@router.get("/chat/bans")
async def internal_chat_ban_list(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, Any]:
    from auth import chat_identity

    rows, total = await chat_identity.list_bans(db, offset=offset, limit=limit)
    return {"rows": rows, "total": total}


class _UserDimReconcileIn(BaseModel):
    mode: Literal["periodic", "incremental"] = "periodic"
    window: int = 500


@router.post("/user-dim/reconcile")
async def internal_user_dim_reconcile(
    body: _UserDimReconcileIn,
    _auth: None = Depends(_require_internal_token),
) -> dict[str, int]:
    """user_dim 周期/增量对账：会话对由 auth 侧自持（业务进程不直连 auth 库）。"""
    from auth import user_dim_sync

    if body.mode == "periodic":
        return {"reconciled": await user_dim_sync.reconcile_user_dim_periodic()}
    source_db, target_db = await user_dim_sync._session_factory()
    try:
        n = await user_dim_sync.reconcile_user_dim_incremental(
            source_db, target_db, window=body.window
        )
        await target_db.commit()
        return {"reconciled": n}
    except Exception:
        await target_db.rollback()
        raise
    finally:
        await source_db.close()
        await target_db.close()


class _UserDimSyncIn(BaseModel):
    user_ids: list[uuid.UUID] = []


@router.post("/user-dim/sync")
async def internal_user_dim_sync(
    body: _UserDimSyncIn,
    _auth: None = Depends(_require_internal_token),
) -> dict[str, int]:
    """按 id 批量回填 user_dim（鉴权/会话对均留 auth 侧）。"""
    from auth import user_dim_sync

    source_db, target_db = await user_dim_sync._session_factory()
    try:
        n = await user_dim_sync.sync_dim_for_ids(source_db, target_db, body.user_ids)
        await target_db.commit()
        return {"synced": n}
    except Exception:
        await target_db.rollback()
        raise
    finally:
        await source_db.close()
        await target_db.close()
