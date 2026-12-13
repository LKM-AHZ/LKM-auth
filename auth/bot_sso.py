"""BOT 面板 SSO 票据签发原语（LKM-bot 面板并入社区后台）。
密钥路线：**复用 ``auth.jwt_keys`` 的 RS256**——私钥只在 auth 进程，bot 侧只持公钥
（挂载与网关同一份 ``deploy/jwt/keys``）。不引入第二套密钥体系；对称共享密钥会让 bot 也能伪造
社区票据，扩大爆炸半径。未配私钥时 ``jwt_keys.encode`` 直接抛错、签发失败，bot 侧面板随之
不可登录（fail-closed，不退化为越权）。
本模块是 auth 包内部件；app 侧**不得**直接 import，只能经 ``auth.seams.mint_bot_sso_ticket``。
"""

from __future__ import annotations

import datetime
import uuid

from auth import jwt_keys
from auth.config import settings

#: bot 面板 SSO 专属 audience（与 lkm:admin / 前台会话隔离）。部署层暴露为
#: LKM_BOT_SSO_AUDIENCE（见 x-bot-sso-env）：这是票据的**隔离边界**，多面板部署可能要区分。
BOT_SSO_AUD = settings.bot_sso_audience
BOT_SSO_TYPE = settings.bot_sso_type
BOT_SSO_ISSUER = settings.bot_sso_issuer
BOT_SSO_ACCOUNT_LEVEL = settings.bot_sso_account_level


_TTL_MAX_SECONDS = 300
#: TTL 下界/兜底：宁可 60s，也不让签发出一个荒谬的有效期。
_TTL_DEFAULT_SECONDS = 60


def _clamp_ttl(value: int) -> int:
    """TTL 钳制：非正 → 兜底默认；超上界 → 钳到上界（见 :data:`_TTL_MAX_SECONDS`）。

    非数字/空白由 ``Settings`` 在装配期拦下（fail-fast），故这里只需处理数值边界。
    """
    if value <= 0:
        return _TTL_DEFAULT_SECONDS
    return min(value, _TTL_MAX_SECONDS)


BOT_SSO_TTL_SECONDS = _clamp_ttl(settings.bot_sso_ttl_seconds)


def mint_ticket(
    *, sub: str, username: str, account_level: str
) -> tuple[str, int]:
    """铸一张 bot 面板 SSO 票据，返回 ``(ticket, expires_in_seconds)``。

    ``account_level`` 不是管理员（:data:`BOT_SSO_ACCOUNT_LEVEL`）时直接抛 ``ValueError``
    （fail-closed）：本票据唯一用途是给 bot 面板换管理员会话，非管理员不该拿到票；调用方
    （internal 端点）另有一层 403。
    """
    if str(account_level) != BOT_SSO_ACCOUNT_LEVEL:
        raise ValueError(
            f"bot SSO ticket requires account_level={BOT_SSO_ACCOUNT_LEVEL}"
        )
    subject = str(sub).strip()
    if not subject:
        raise ValueError("bot SSO ticket requires a non-empty subject")
    display_name = str(username).strip()
    if not display_name:
        raise ValueError("bot SSO ticket requires a non-empty username")

    now = datetime.datetime.now(datetime.UTC)
    payload: dict[str, object] = {
        "iss": BOT_SSO_ISSUER,
        "aud": BOT_SSO_AUD,
        "sub": subject,
        "username": display_name,
        "account_level": BOT_SSO_ACCOUNT_LEVEL,
        "type": BOT_SSO_TYPE,
        # 一次性消费标识：bot 侧落 TTL 表，重复出现即拒（防重放）。
        "jti": uuid.uuid4().hex,
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(seconds=BOT_SSO_TTL_SECONDS)).timestamp()),
    }
    return jwt_keys.encode(payload), BOT_SSO_TTL_SECONDS
