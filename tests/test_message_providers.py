"""Outbound messages use real transport contracts without sending live messages."""

import json
import smtplib
from unittest.mock import MagicMock
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import SecretStr

from auth import deps
from auth.config import Settings
from auth.providers.cloud_sms import CloudSmsProvider
from auth.providers.console import ConsoleEmailProvider, ConsoleSmsProvider
from auth.providers.http_sms import HttpSmsProvider
from auth.providers.smtp import SmtpEmailProvider


def config(**values):
    return Settings(_env_file=None, **values)


def test_selection_and_console_production_guard(monkeypatch):
    monkeypatch.setattr(deps, "settings", config())
    monkeypatch.setattr(deps, "is_test_env", lambda: True)
    assert isinstance(deps.get_email_provider(), ConsoleEmailProvider)
    assert isinstance(deps.get_sms_provider(), ConsoleSmsProvider)
    monkeypatch.setattr(deps, "is_test_env", lambda: False)
    with pytest.raises(RuntimeError, match="SMTP"):
        deps.get_email_provider()
    with pytest.raises(RuntimeError, match="SMS"):
        deps.get_sms_provider()
    monkeypatch.setattr(deps.settings, "email_provider", "console")
    monkeypatch.setattr(deps.settings, "sms_provider", "console")
    with pytest.raises(RuntimeError, match="test-only"):
        deps.get_email_provider()
    with pytest.raises(RuntimeError, match="test-only"):
        deps.get_sms_provider()


@pytest.mark.parametrize("security", ["starttls", "ssl", "plain"])
async def test_smtp_message_types_and_tls(monkeypatch, security):
    client = MagicMock()
    client.__enter__.return_value = client
    client.send_message.return_value = {}
    smtp, smtp_ssl = MagicMock(return_value=client), MagicMock(return_value=client)
    monkeypatch.setattr(smtplib, "SMTP", smtp)
    monkeypatch.setattr(smtplib, "SMTP_SSL", smtp_ssl)
    provider = SmtpEmailProvider(
        config(
            smtp_host="mail.example.test",
            smtp_from="LKM <sender@example.test>",
            smtp_username="sender",
            smtp_password=SecretStr("password"),
            smtp_security=security,
        )
    )
    await provider.send_code("user@example.test", "123456")
    await provider.send_magic_link(
        "user@example.test", "https://example.test/login?token=test"
    )
    await provider.send_alert("user@example.test", "Security alert")
    assert client.login.call_count == 3
    assert client.starttls.call_count == (3 if security == "starttls" else 0)
    assert (smtp_ssl if security == "ssl" else smtp).call_count == 3
    messages = [x.args[0] for x in client.send_message.call_args_list]
    assert "123456" in messages[0].get_content()
    assert "token=test" in messages[1].get_content()
    assert "Security alert" in messages[2].get_content()
    assert all(m["To"] == "user@example.test" for m in messages)
    client.send_message.side_effect = smtplib.SMTPDataError(550, b"sensitive-code")
    with pytest.raises(RuntimeError, match=r"^SMTP delivery failed$"):
        await provider.send_code("user@example.test", "123456")


async def test_http_sms_contract_and_rejection(monkeypatch):
    requests = []
    failure = False

    def handle(request):
        requests.append(request)
        return httpx.Response(200, json={"success": not failure})

    factory = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: factory(**kw, transport=httpx.MockTransport(handle)),
    )
    provider = HttpSmsProvider(
        config(sms_http_url="https://sms.example.test/send", sms_http_token="secret")
    )
    await provider.send_code("+8613800000000", "123456")
    await provider.send_alert("+8613800000000", "alert")
    assert json.loads(requests[0].content) == {
        "phone": "+8613800000000",
        "kind": "code",
        "code": "123456",
    }
    assert requests[0].headers["Authorization"] == "Bearer secret"
    failure = True
    with pytest.raises(RuntimeError, match=r"^SMS delivery failed$"):
        await provider.send_code("+8613800000000", "123456")


@pytest.mark.parametrize("vendor", ["aliyun", "tencent"])
async def test_cloud_sms_signs_and_checks_business_result(monkeypatch, vendor):
    requests = []
    failure = False

    def handle(request):
        requests.append(request)
        if vendor == "aliyun":
            result = {"Code": "Rejected" if failure else "OK"}
        else:
            result = {
                "Response": {
                    "SendStatusSet": [{"Code": "Rejected" if failure else "Ok"}]
                }
            }
        return httpx.Response(200, json=result)

    factory = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: factory(**kw, transport=httpx.MockTransport(handle)),
    )
    provider = CloudSmsProvider(
        config(
            sms_aliyun_access_key_id="key",
            sms_aliyun_access_key_secret="secret",
            sms_aliyun_sign_name="LKM",
            sms_aliyun_code_template="code-template",
            sms_aliyun_alert_template="alert-template",
            sms_tencent_secret_id="key",
            sms_tencent_secret_key="secret",
            sms_tencent_app_id="app",
            sms_tencent_sign_name="LKM",
            sms_tencent_code_template="code-template",
            sms_tencent_alert_template="alert-template",
        ),
        vendor,
    )
    await provider.send_code("+8613800000000", "123456")
    await provider.send_alert("+8613800000000", "alert")
    auth = requests[0].headers["Authorization"]
    assert auth.startswith(
        "ACS3-HMAC-SHA256" if vendor == "aliyun" else "TC3-HMAC-SHA256"
    )
    if vendor == "aliyun":
        params = parse_qs(requests[0].content.decode())
        assert params["TemplateCode"] == ["code-template"]
        assert json.loads(params["TemplateParam"][0]) == {"code": "123456"}
        assert not requests[0].url.query
    else:
        body = json.loads(requests[0].content)
        assert body["TemplateParamSet"] == ["123456"]
        assert body["TemplateId"] == "code-template"
    failure = True
    with pytest.raises(RuntimeError, match="delivery rejected"):
        await provider.send_code("+8613800000000", "123456")


async def test_internal_delivery_requires_token_and_invokes_provider(
    auth_front_client, monkeypatch
):
    from auth import channels
    from auth.config import settings

    sent = []

    class Mail:
        async def send_code(self, email, code):
            sent.append((email, code))

        async def send_magic_link(self, email, link):
            sent.append((email, link))

    monkeypatch.setattr(settings, "auth_http_token", SecretStr("internal-test-token"))
    monkeypatch.setattr(deps, "get_email_provider", lambda: Mail())
    monkeypatch.setattr(channels, "get_email_provider", lambda: Mail())
    path = "/api/v1/auth/internal/messages"
    body = {"channel": "email", "contact": "user@example.test", "code": "123456"}
    denied = await auth_front_client.post(path + "/code", json=body)
    assert denied.status_code == 401
    assert sent == []
    headers = {"Authorization": "Bearer internal-test-token"}
    response = await auth_front_client.post(path + "/code", json=body, headers=headers)
    assert response.status_code == 200
    response = await auth_front_client.post(
        path + "/magic-link",
        headers=headers,
        json={
            "email": "user@example.test",
            "link": "https://example.test/login?token=test",
        },
    )
    assert response.status_code == 200
    assert len(sent) == 2
