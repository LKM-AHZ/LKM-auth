"""AUTH 独立进程的 2FA 设置流程 HTTP 测试。

覆盖两个真实线上问题：
- router_2fa / router_passkey 曾用 auth.ports.authz.RequireLevel，该端口在
  auth 独立进程里未绑定（只有 app 侧 boot.assemble 绑），导致 /auth/2fa/setup/*
  与 /auth/2fa/setup/confirm 500 PortNotBound。现改走 auth.deps 本地 RequireLevel。
- 管理员首次强制设置的 temp_token 曾只有 60s，扫码/填码稍慢即 401；现与
  SetupTransaction 对齐到 10 分钟。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from typing import Any

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from auth.security import TEMP_SETUP_EXPIRE_SECONDS, decode_temp_token


def _totp_code_now(secret: str) -> str:
    key = base64.b32decode(secret, casefold=True)
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (
        struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    ) % 1_000_000
    return f"{code:06d}"


async def test_normal_user_totp_setup_confirm_and_status(
    auth_db: AsyncSession,
    auth_front_client: AsyncClient,
    auth_user_factory: Any,
) -> None:
    user = await auth_user_factory(
        username="totp_flow", account_level="normal", role="member"
    )
    headers = {"Authorization": f"Bearer {user.token}"}

    begin = await auth_front_client.post(
        "/api/v1/auth/2fa/setup/begin", headers=headers
    )
    assert begin.status_code == 200, begin.text
    setup = begin.json()["data"]
    assert setup["secret"] and setup["qr_code_uri"]

    complete = await auth_front_client.post(
        "/api/v1/auth/2fa/setup/complete",
        json={"code": _totp_code_now(setup["secret"])},
        headers=headers,
    )
    assert complete.status_code == 200, complete.text
    assert len(complete.json()["data"]["recovery_codes"]) == 10

    confirm = await auth_front_client.post(
        "/api/v1/auth/2fa/setup/confirm", headers=headers
    )
    assert confirm.status_code == 200, confirm.text

    status = await auth_front_client.get("/api/v1/auth/2fa/status", headers=headers)
    assert status.status_code == 200, status.text
    assert status.json()["data"]["enabled"] is True


async def test_admin_forced_setup_temp_token_lives_10_minutes(
    auth_db: AsyncSession,
    auth_front_client: AsyncClient,
    auth_user_factory: Any,
) -> None:
    await auth_user_factory(
        username="totp_admin", account_level="admin", role="super_admin"
    )
    login = await auth_front_client.post(
        "/api/v1/auth/login/password",
        json={"account": "totp_admin", "password": "secret123456"},
    )
    assert login.status_code == 200, login.text
    data = login.json()["data"]
    assert data["setup_required"] is True
    temp_token = data["temp_token"]
    payload = decode_temp_token(temp_token)
    assert payload["exp"] - payload["iat"] == TEMP_SETUP_EXPIRE_SECONDS

    begin = await auth_front_client.post(
        "/api/v1/auth/2fa/setup/temp", params={"temp_token": temp_token}
    )
    assert begin.status_code == 200, begin.text
    secret = begin.json()["data"]["secret"]

    complete = await auth_front_client.post(
        "/api/v1/auth/2fa/setup/complete/temp",
        params={"temp_token": temp_token, "code": _totp_code_now(secret)},
    )
    assert complete.status_code == 200, complete.text
    tokens = complete.json()["data"]
    assert tokens["access_token"] and tokens["refresh_token"]

    confirm = await auth_front_client.post(
        "/api/v1/auth/2fa/setup/confirm",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert confirm.status_code == 200, confirm.text
