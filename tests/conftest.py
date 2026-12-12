"""LKM-auth 测试基础设施（**纯 auth**：只建 auth 独立库，不依赖业务仓 app/boot）。

与 LKM-service 的 ``tests/conftest.py`` 同源，但刻意只保留 auth 侧需要的部分——
两仓互不 import（生产代码跨仓只走网络，由 import-linter 契约强制），测试基建同样不跨仓耦合，
故这里是「同源的第二份」，而非共享包。

提供：

- ``auth_db``：auth 独立库的 **database-per-test** 隔离会话（session 级建好含全部表的
  模板库，每测 ``CREATE DATABASE ... TEMPLATE`` 克隆一个完全私有的库，测末 DROP）。
- ``auth_front_client`` / ``auth_app_client``：以 ASGITransport 起 ``auth.main.app``
  （不触发 lifespan），把 ``get_auth_session`` override 到本测 ``auth_db``。
- ``auth_user_uid`` / ``auth_user_factory`` / :class:`AuthUser`：在 auth 库造真实用户。
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import uuid
from collections.abc import AsyncGenerator, Iterator
from dataclasses import dataclass
from typing import Annotated, Any

# 测试标志：auth.config.is_test_env() 读它（放行占位密钥等宽松环境）。
# 必须在导入 auth.* 之前置位。
os.environ["PYTEST_RUNNING"] = "1"

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool, StaticPool

from auth import register_models
from auth.config import settings
from auth.db.base import auth_metadata
from auth.db.shared_objects import ensure_shared_objects

# 必须先注册全部模型：auth_metadata 本身是空的，只有 register_models() 才会把
# users/profiles/audit/outbox 等表挂进去（单文件跑时没有任何模块先导入它）。
register_models()

# 复用类型的别名，供各测试文件 import 使用
DB = Annotated[AsyncSession, pytest.fixture]
Client = Annotated[AsyncClient, pytest.fixture]


# ───────────────────────────────────────────────────────────────────────
# RS256 测试密钥（服务已移除 HS256 对称兼容）
#
# auth 只签发/接受 RS256，测试不再有「无密钥即 HS 默认」的兜底，故这里生成一对进程内
# 临时 RSA 密钥注入 ``settings``。个别测试若要覆盖密钥状态，用 monkeypatch 在函数级
# 改写即可——函数级晚于本 session fixture 生效，且测末会自动还原到这里的注入值。
# ───────────────────────────────────────────────────────────────────────
_RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_RSA_PRIVATE_PEM = _RSA_KEY.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
).decode("ascii")
_RSA_PUBLIC_PEM = (
    _RSA_KEY.public_key()
    .public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    .decode("ascii")
)


@pytest.fixture(scope="session", autouse=True)
def _rs256_test_keys() -> Iterator[None]:
    """给全套件注入一对 RSA 密钥（RS256-only 下签发/验签的硬前置）。"""
    import auth.jwt_keys as _jwt_keys

    settings.jwt_private_key = SecretStr(_RSA_PRIVATE_PEM)
    settings.jwt_public_key = SecretStr(_RSA_PUBLIC_PEM)
    settings.jwt_private_key_file = ""
    settings.jwt_public_key_file = ""
    # 复位运行期缓存，避免跨会话残留（按 PEM 文本缓存，文本变了本会自然失效）
    _jwt_keys._fetched_public_pem = None
    yield


#: 兜底 PG 容器名（`_ensure_pg_shared_objects` 里按需启动，session 结束时销毁）。
_PG_CONTAINER: str | None = None


@pytest.fixture(scope="session", autouse=True)
def _ensure_pg_shared_objects() -> None:
    """确保 auth 库装有建表前置的共享对象。

    1. ``pg_trgm`` 扩展（trgm 索引 opclass 依赖它）；
    2. ``public.uuid_generate_v7()``（UUID 主键列的 server_default 目标，RFC 9562 uuid7）。

    两者都建在 **public**。幂等；库不可达时静默跳过，交由既有 DB fixture 给出更明确的
    连接错误。

    **本 fixture 必须是第一个碰库的**：它也是「本地没有 PG 时用 docker 起兜底实例」的
    入口（``_pg_bootstrap.start``）。
    """

    global _PG_CONTAINER

    from tests import _pg_bootstrap

    _PG_CONTAINER = _pg_bootstrap.start(settings)

    async def _run() -> None:
        # 与生产建库链同源（auth.db.shared_objects），避免测试与生产漂移。
        engine = create_async_engine(settings.auth_database_url, poolclass=NullPool)
        try:
            async with engine.begin() as conn:
                await ensure_shared_objects(conn)
        finally:
            await engine.dispose()

    with contextlib.suppress(Exception):
        asyncio.run(_run())


# ───────────────────────────────────────────────────────────────────────
# database-per-test：模板库 + 文件级克隆
#
# session 级把「已建好全部表」的库留作模板，每个测试用 PG 原生的
# ``CREATE DATABASE ... TEMPLATE`` 克隆（文件级拷贝），测末 DROP。每测拿到的是一个
# **完全私有、零残留**的库。
#
#   配方推理：
#   - SQLAlchemy Async 不具备 join-external-transaction → 每测一个物理隔离单元仍是 PG 唯一
#     可靠等价（单长活会话内 POST→GET 同见未提交数据）。
#   - 模板库名含 pid：pytest-xdist 各 worker 是独立进程且进程内测试串行，故各 worker 独占
#     自己的模板库（也绕开 PG「模板库被其它会话占用时不可克隆」的限制）。
#   - CREATE/DROP DATABASE 不能在事务内执行 → 维护连接显式用 AUTOCOMMIT。
# ───────────────────────────────────────────────────────────────────────
_PID = os.getpid()
_TMPL_AUTH = f"lkm_auth_tmpl_{_PID}"

_db_counter = iter(range(10**9))


def _next_db(kind: str) -> str:
    """生成测试专属库名：``<kind><pid>_<n>``（pid 保证跨 xdist worker 不撞名）。"""
    return f"{kind}{_PID}_{next(_db_counter)}"


def _db_url(base_url: str, db_name: str) -> str:
    """把连接串的库名换成 ``db_name``，host/port/账号/口令原样保留。"""
    return (
        make_url(base_url).set(database=db_name).render_as_string(hide_password=False)
    )


def _maint_engine(base_url: str = "") -> AsyncEngine:
    """维护连接：连 ``base_url``（缺省 auth 库）、AUTOCOMMIT（建删库不能在事务内）、
    NullPool（可并发开多条）。"""
    return create_async_engine(
        base_url or settings.auth_database_url,
        isolation_level="AUTOCOMMIT",
        poolclass=NullPool,
    )


async def _build_template(name: str, base_url: str, metadatas: tuple[Any, ...]) -> None:
    """建模板库：template0 起底（不带主库既有数据/扩展）→ 共享对象 → 全量建表。"""
    maint = _maint_engine(base_url)
    try:
        async with maint.connect() as conn:
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            await conn.execute(text(f'CREATE DATABASE "{name}" TEMPLATE template0'))
    finally:
        await maint.dispose()
    eng = create_async_engine(_db_url(base_url, name), poolclass=StaticPool)
    try:
        async with eng.begin() as conn:
            await ensure_shared_objects(conn)
            for md in metadatas:
                await conn.run_sync(md.create_all)
    finally:
        await eng.dispose()
    await _seal_template(name, base_url)


async def _seal_template(name: str, base_url: str) -> None:
    """封库：踢掉模板库上的残留会话，并禁止再连。

    本仓 PG 可能预载 timescaledb，其后台 worker 会附着到新建的库上；一旦它挂到模板库，
    ``CREATE DATABASE ... TEMPLATE`` 就会随机抛 “source database ... is being accessed
    by other users”。模板建好后不再需要被连接——克隆是文件级拷贝，并不要求源库可连。
    """
    maint = _maint_engine(base_url)
    try:
        async with maint.connect() as conn:
            await conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :d AND pid <> pg_backend_pid()"
                ),
                {"d": name},
            )
            await conn.execute(text(f'ALTER DATABASE "{name}" ALLOW_CONNECTIONS false'))
    finally:
        await maint.dispose()


async def _drop_database(name: str, base_url: str = "") -> None:
    """删库（WITH FORCE 连残留会话一并清掉），幂等。"""
    maint = _maint_engine(base_url)
    try:
        async with maint.connect() as conn:
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    finally:
        await maint.dispose()


@pytest.fixture(scope="session", autouse=True)
def _pg_templates(_ensure_pg_shared_objects: None) -> Iterator[None]:
    """session 级建 auth 模板库，测毕清理。"""

    async def _build() -> None:
        await _build_template(
            _TMPL_AUTH, settings.auth_database_url, (auth_metadata,)
        )

    async def _cleanup() -> None:
        with contextlib.suppress(Exception):
            await _drop_database(_TMPL_AUTH, settings.auth_database_url)

    asyncio.run(_build())
    try:
        yield
    finally:
        asyncio.run(_cleanup())
        if _PG_CONTAINER is not None:
            from tests import _pg_bootstrap

            _pg_bootstrap.stop(_PG_CONTAINER)


@contextlib.asynccontextmanager
async def _cloned_session(
    base_url: str, template: str, kind: str
) -> AsyncGenerator[AsyncSession]:
    """克隆模板库 → 交出一个长活会话，退出时删库。

    会话仍是「单长活会话 override」语义（同一连接同一事务，POST→GET 同见未提交数据）。
    删库放在 finally：库名含 pid、建前先 DROP IF EXISTS，故即便上轮崩溃残留也不影响正确性。
    """
    name = _next_db(kind)
    maint = _maint_engine(base_url)
    try:
        async with maint.connect() as conn:
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            await conn.execute(text(f'CREATE DATABASE "{name}" TEMPLATE "{template}"'))
        engine: AsyncEngine = create_async_engine(
            _db_url(base_url, name), poolclass=StaticPool
        )
        try:
            # 预热：先建好那唯一物理连接（StaticPool 用毕归还、不关闭）。否则会话首次取连接
            # 才做 provisioning，测试里的并发查询会撞
            # “This session is provisioning a new connection; concurrent operations are not
            # permitted”。
            async with engine.connect() as conn:
                await conn.execute(text("select 1"))
            factory = async_sessionmaker(
                autocommit=False, autoflush=False, bind=engine, expire_on_commit=False
            )
            session: AsyncSession = factory()
            try:
                yield session
            finally:
                await session.close()
        finally:
            await engine.dispose()
    finally:
        with contextlib.suppress(Exception):
            async with maint.connect() as conn:
                await conn.execute(
                    text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
                )
        await maint.dispose()


# ───────────────────────────────────────────────────────────────────────
# auth_db / auth HTTP 宿主
# ───────────────────────────────────────────────────────────────────────
@pytest.fixture
async def auth_db() -> AsyncGenerator[AsyncSession]:
    """auth 独立库隔离会话：克隆 auth 模板库，语义同 LKM-service 的 ``db``。"""
    async with _cloned_session(settings.auth_database_url, _TMPL_AUTH, "a") as session:
        yield session


@pytest.fixture
async def auth_front_client(auth_db: AsyncSession) -> AsyncGenerator[AsyncClient]:
    """前台 auth HTTP 宿主：**auth 独立进程** ``auth.main.app`` + auth 库会话。

    以 ASGITransport（不触发 lifespan）起 ``auth.main.app``，并把 ``get_auth_session``
    override 到本测 ``auth_db``——使前台 auth 路由的 User/TOTP/RefreshToken 读写落到该测量
    auth 真值，与测试体直呼 ``auth_db``（flush 未 commit 即 POST→GET 同见）共享同一长活会话。
    """
    from auth.db.session import get_auth_session
    from auth.main import app as auth_app

    async def override_get_auth() -> AsyncGenerator[AsyncSession]:
        yield auth_db

    auth_app.dependency_overrides[get_auth_session] = override_get_auth
    transport = ASGITransport(app=auth_app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            yield c
    finally:
        auth_app.dependency_overrides.pop(get_auth_session, None)


@pytest.fixture
async def auth_app_client(auth_db: AsyncSession) -> AsyncGenerator[AsyncClient]:
    """AUTH 独立进程 admin 会话写面相的 HTTP 客户端。

    直接起 :data:`auth.main.app`（module singleton ``create_auth_app``，**不触发
    lifespan**），并把该 AUTH 进程里唯一 auth-库通道 ``auth.db.session.get_auth_session``
    override 到本测传入的 ``auth_db`` 会话。测毕只撤销本 fixture 注入的键。
    """
    from auth.db.session import get_auth_session
    from auth.main import app as auth_app

    async def override_get_auth_session() -> AsyncGenerator[AsyncSession]:
        yield auth_db

    auth_app.dependency_overrides[get_auth_session] = override_get_auth_session
    transport = ASGITransport(app=auth_app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            yield c
    finally:
        auth_app.dependency_overrides.pop(get_auth_session, None)


# ───────────────────────────────────────────────────────────────────────
# auth_user：身份工厂
# ───────────────────────────────────────────────────────────────────────
@dataclass
class AuthUser:
    """在 auth 独立库建立的用户身份。"""

    id: uuid.UUID  # auth 库 uuid 主键（uuid7，PG server_default 生成）
    username: str
    account_level: str
    token: str  # 该用户在 auth 库 mint 的 Web Bearer access token


async def auth_user_uid(
    auth_db: AsyncSession,
    *,
    username: str = "alice",
    account_level: str = "normal",
    email: str | None = None,
    nickname: str | None = None,
    avatar: str | None = None,
    role: str = "member",
    with_token: bool = True,
) -> AuthUser:
    """在 auth 独立库建一线用户并返回 :class:`AuthUser`。

    ``auth_db`` 是调用测试内连到 auth 独立库的会话（database-per-test：整库克隆模板）。
    用户 id 为 uuid7（PG server_default 生成，本测内稳定）；返回 token 供把该用户作为
    "current 登录身份"发起 HTTP。
    """
    from auth.models import Profile, User
    from auth.security import create_access_token, hashpwd

    user = User(
        username=username,
        email=email,
        hashed_password=await hashpwd("secret123456"),
        account_level=account_level,
    )
    auth_db.add(user)
    await auth_db.flush()
    auth_db.add(
        Profile(
            user_id=user.id,
            nickname=nickname,
            avatar=avatar,
            role=role,
        )
    )
    await auth_db.flush()
    token: str | None = None
    if with_token:
        token = create_access_token(
            user_id=user.id,
            account_level=str(user.account_level),
            role=role,
            token_version=user.token_version,
        )
    return AuthUser(
        id=user.id, username=username, account_level=account_level, token=token or ""
    )


@pytest.fixture
async def auth_user_factory(auth_db: AsyncSession) -> Any:
    """返回 :func:`auth_user_uid` 绑定到本测 auth 库的便捷闭包。"""

    async def _make(**kw: Any) -> AuthUser:
        return await auth_user_uid(auth_db, **kw)

    return _make


# ───────────────────────────────────────────────────────────────────────
# 全局 engine 跨 loop 清理
#
# auth/db/session.py 有模块级惰性 engine 单例：一旦在某个测试的 event loop 内被建立，
# 就被绑定到那个 loop；后续测试用新 loop 复用连接池时会抛 asyncpg
# 「got Future attached to a different loop」。每测后 dispose 单例，令各测试都在自身 loop
# 内重建引擎（conftest 自建的克隆库引擎为独立实例，不受影响）。
# ───────────────────────────────────────────────────────────────────────
@pytest.fixture(autouse=True)
async def _reset_global_engines() -> AsyncGenerator[None]:
    yield
    from auth.db.session import dispose_auth_engine, dispose_engine

    await dispose_engine()
    await dispose_auth_engine()
