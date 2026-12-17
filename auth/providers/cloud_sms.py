"""Alibaba ACS3 and Tencent TC3 SMS APIs over HTTPS."""

import hashlib
import hmac
import json
import time
import uuid
from datetime import UTC, datetime
from urllib.parse import quote, urlencode

import httpx

from auth.config import Settings
from auth.providers.base import SmsProvider
from auth.secrets import reveal


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _mac(key: bytes, value: str) -> bytes:
    return hmac.new(key, value.encode(), hashlib.sha256).digest()


class CloudSmsProvider(SmsProvider):
    def __init__(self, config: Settings, vendor: str) -> None:
        self.config, self.vendor = config, vendor
        if vendor == "aliyun":
            required = (
                config.sms_aliyun_access_key_id,
                reveal(config.sms_aliyun_access_key_secret),
                config.sms_aliyun_sign_name,
                config.sms_aliyun_code_template,
            )
        else:
            required = (
                config.sms_tencent_secret_id,
                reveal(config.sms_tencent_secret_key),
                config.sms_tencent_app_id,
                config.sms_tencent_sign_name,
                config.sms_tencent_code_template,
            )
        if not all(required):
            raise RuntimeError(
                f"Incomplete {vendor} SMS credentials/sign/template configuration"
            )

    async def _request(self, url: str, headers: dict[str, str], body: str) -> dict:
        try:
            async with httpx.AsyncClient(
                timeout=self.config.sms_http_timeout_s
            ) as client:
                response = await client.post(url, headers=headers, content=body)
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    raise ValueError("invalid response")
                return data
        except (httpx.HTTPError, ValueError):
            raise RuntimeError("SMS delivery failed") from None

    async def _send(self, phone: str, value: str, *, alert: bool) -> None:
        c = self.config
        if self.vendor == "aliyun":
            template = (
                c.sms_aliyun_alert_template if alert else c.sms_aliyun_code_template
            )
            if not template:
                raise RuntimeError("Missing Alibaba SMS alert template")
            params = {
                "PhoneNumbers": phone,
                "SignName": c.sms_aliyun_sign_name,
                "TemplateCode": template,
                "TemplateParam": json.dumps(
                    {
                        c.sms_aliyun_alert_param
                        if alert
                        else c.sms_aliyun_code_param: value
                    },
                    ensure_ascii=False,
                ),
            }
            body = urlencode(sorted(params.items()), quote_via=quote, safe="~")
            headers = {
                "host": "dysmsapi.aliyuncs.com",
                "x-acs-action": "SendSms",
                "x-acs-version": "2017-05-25",
                "x-acs-date": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "x-acs-signature-nonce": uuid.uuid4().hex,
                "x-acs-content-sha256": _sha(body),
            }
            names = ";".join(sorted(headers))
            canonical_headers = "".join(
                f"{key}:{headers[key]}\n" for key in sorted(headers)
            )
            canonical = f"POST\n/\n\n{canonical_headers}\n{names}\n{_sha(body)}"
            signature = _mac(
                reveal(c.sms_aliyun_access_key_secret).encode(),
                f"ACS3-HMAC-SHA256\n{_sha(canonical)}",
            ).hex()
            headers["Authorization"] = (
                f"ACS3-HMAC-SHA256 Credential={c.sms_aliyun_access_key_id},"
                f"SignedHeaders={names},Signature={signature}"
            )
            result = await self._request(
                "https://dysmsapi.aliyuncs.com/",
                {**headers, "Content-Type": "application/x-www-form-urlencoded"},
                body,
            )
            if result.get("Code") != "OK":
                raise RuntimeError("Alibaba SMS delivery rejected")
        else:
            template = (
                c.sms_tencent_alert_template if alert else c.sms_tencent_code_template
            )
            if not template:
                raise RuntimeError("Missing Tencent SMS alert template")
            body = json.dumps(
                {
                    "PhoneNumberSet": [phone],
                    "SmsSdkAppId": c.sms_tencent_app_id,
                    "SignName": c.sms_tencent_sign_name,
                    "TemplateId": template,
                    "TemplateParamSet": [value],
                },
                separators=(",", ":"),
                ensure_ascii=False,
            )
            timestamp = int(time.time())
            day = datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%d")
            host, content_type = (
                "sms.tencentcloudapi.com",
                "application/json; charset=utf-8",
            )
            names = "content-type;host"
            canonical = f"POST\n/\n\ncontent-type:{content_type}\nhost:{host}\n\n{names}\n{_sha(body)}"
            scope = f"{day}/sms/tc3_request"
            key = _mac(
                _mac(
                    _mac(("TC3" + reveal(c.sms_tencent_secret_key)).encode(), day),
                    "sms",
                ),
                "tc3_request",
            )
            signature = _mac(
                key, f"TC3-HMAC-SHA256\n{timestamp}\n{scope}\n{_sha(canonical)}"
            ).hex()
            headers = {
                "Host": host,
                "Content-Type": content_type,
                "X-TC-Action": "SendSms",
                "X-TC-Version": "2021-01-11",
                "X-TC-Region": c.sms_tencent_region,
                "X-TC-Timestamp": str(timestamp),
                "Authorization": f"TC3-HMAC-SHA256 Credential={c.sms_tencent_secret_id}/{scope}, SignedHeaders={names}, Signature={signature}",
            }
            result = await self._request(f"https://{host}/", headers, body)
            response = result.get("Response")
            statuses = (
                response.get("SendStatusSet") if isinstance(response, dict) else None
            )
            if (
                not isinstance(response, dict)
                or not isinstance(statuses, list)
                or len(statuses) != 1
                or not isinstance(statuses[0], dict)
                or statuses[0].get("Code") != "Ok"
                or "Error" in response
            ):
                raise RuntimeError("Tencent SMS delivery rejected")

    async def send_code(self, phone: str, code: str) -> None:
        await self._send(phone, code, alert=False)

    async def send_alert(self, phone: str, message: str) -> None:
        await self._send(phone, message, alert=True)
