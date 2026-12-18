"""生产站点身份门禁（auth 侧）。

与 LKM-service 的 `tests/test_security_middleware.py` 同组用例**互为镜像**：两仓各自
持半份身份配置，任何一侧漏改都会让认证面半新半旧，故两侧都要独立守住。

守的是「占位域名静默带上线」：身份写成 localhost / .example 时进程照常启动，但
Passkey 被浏览器拒绝、OAuth 与回跳指向不可达地址、预签名 URL 签名不匹配——全部只在
真实用户面前失败，没有任何 5xx 可告警。

本文件刻意**不碰 DB / Redis**：只构造 `Settings` 调 `assert_web_security_configured()`，
故不需要 auth 库的 conftest 夹具。
"""

from __future__ import annotations

import pytest

from auth.config import Settings

#: 一组自洽的真实生产身份；各用例在其上覆盖单个字段。
_REAL_SITE = {
    "rp_id": "lkm.test",
    "origin": "https://lkm.test",
    "github_redirect_uri": "https://lkm.test/api/v1/auth/oauth/github/callback",
    "frontend_callback": "https://lkm.test/login/success",
    "s3_public_endpoint_url": "https://lkm.test",
    "livekit_public_url": "wss://lkm.test",
    "allowed_hosts": "lkm.test,www.lkm.test,backend,auth,127.0.0.1,localhost",
}


def _settings(**overrides: object) -> Settings:
    values: dict[str, object] = {"env": "production", **_REAL_SITE, **overrides}
    # 仅用于通过既有的密钥门禁（`_no_insecure_secrets_outside_dev`），与本组用例无关。
    values.setdefault("totp_encryption_key", "t" * 40)
    values.setdefault("verification_code_pepper", "p" * 40)
    values.setdefault("auth_http_url", "http://auth:8001")
    values.setdefault("auth_http_token", "k" * 40)
    return Settings(**values)  # type: ignore[arg-type]


def test_real_production_identity_passes() -> None:
    _settings().assert_web_security_configured()  # 不抛即通过


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("rp_id", "localhost"),
        ("rp_id", "community.example"),
        ("origin", "http://localhost"),
        ("origin", "https://community.example"),
        ("github_redirect_uri", "http://localhost/api/v1/auth/oauth/github/callback"),
        ("frontend_callback", "https://community.example/login/success"),
        ("s3_public_endpoint_url", "http://localhost"),
        ("livekit_public_url", "ws://localhost:7880"),
    ],
)
def test_production_rejects_placeholder_identity(field: str, value: str) -> None:
    with pytest.raises(ValueError, match="站点身份仍是占位"):
        _settings(**{field: value}).assert_web_security_configured()


def test_production_rejects_rp_id_not_matching_origin() -> None:
    """只改网关域名、漏改 RP ID：WebAuthn 会拒绝全部 Passkey，必须启动即拦。"""
    with pytest.raises(ValueError, match="可注册域后缀"):
        _settings(rp_id="old.test").assert_web_security_configured()


def test_production_rejects_callback_host_drift() -> None:
    """换域名漏改回调：登录成功后会跳到不可达地址。"""
    with pytest.raises(ValueError, match="与 LKM_ORIGIN 不一致"):
        _settings(
            frontend_callback="https://old.test/login/success"
        ).assert_web_security_configured()


def test_production_rejects_s3_host_drift() -> None:
    """预签名 host 与页面 origin 不一致 → 上传/下载报 403 SignatureDoesNotMatch。"""
    with pytest.raises(ValueError, match="SignatureDoesNotMatch"):
        _settings(
            s3_public_endpoint_url="https://cdn.other.test"
        ).assert_web_security_configured()


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("origin", "http://lkm.test", "https"),
        ("livekit_public_url", "ws://lkm.test", "wss"),
    ],
)
def test_production_rejects_plaintext_identity(
    field: str, value: str, expected: str
) -> None:
    """明文身份会让 Secure cookie 与 WebAuthn 整体失效。"""
    with pytest.raises(ValueError, match=expected):
        _settings(**{field: value}).assert_web_security_configured()


def test_production_allows_empty_optional_urls() -> None:
    """未启用存储/通话时这两个可留空，不能误杀。"""
    _settings(
        s3_public_endpoint_url="", livekit_public_url=""
    ).assert_web_security_configured()


def test_production_still_requires_allowed_hosts() -> None:
    """既有门禁不能被新校验顶掉：Host 白名单仍必填。"""
    with pytest.raises(ValueError, match="LKM_ALLOWED_HOSTS"):
        _settings(allowed_hosts="").assert_web_security_configured()


def test_dev_allows_placeholder_identity() -> None:
    """dev 必须继续能用 localhost 跑（否则本地开发与测试套件全废）。"""
    Settings(env="dev").assert_web_security_configured()  # 不抛即通过
