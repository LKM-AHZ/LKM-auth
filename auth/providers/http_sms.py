"""JSON SMS gateway: POST {phone, kind, code|message}, Bearer authentication."""

from urllib.parse import urlsplit

import httpx

from auth.config import Settings
from auth.providers.base import SmsProvider
from auth.secrets import reveal


class HttpSmsProvider(SmsProvider):
    def __init__(self, config: Settings) -> None:
        self.config = config
        url = urlsplit(config.sms_http_url)
        if url.scheme not in {"http", "https"} or not url.hostname or url.username:
            raise RuntimeError("HTTP SMS requires a valid LKM_SMS_HTTP_URL")
        if not reveal(config.sms_http_token):
            raise RuntimeError("HTTP SMS requires LKM_SMS_HTTP_TOKEN")

    async def _send(self, payload: dict[str, str]) -> None:
        try:
            async with httpx.AsyncClient(
                timeout=self.config.sms_http_timeout_s, follow_redirects=False
            ) as client:
                response = await client.post(
                    self.config.sms_http_url,
                    headers={
                        "Authorization": f"Bearer {reveal(self.config.sms_http_token)}"
                    },
                    json=payload,
                )
                response.raise_for_status()
                # Gateways may use a 2xx response with an explicit business failure.
                if response.status_code != 204:
                    result = response.json()
                    if (
                        not isinstance(result, dict)
                        or result.get("success") is not True
                    ):
                        raise ValueError("gateway rejected request")
        except (httpx.HTTPError, ValueError):
            # Gateway URLs/bodies can echo credentials and verification codes.
            raise RuntimeError("SMS delivery failed") from None

    async def send_code(self, phone: str, code: str) -> None:
        await self._send({"phone": phone, "kind": "code", "code": code})

    async def send_alert(self, phone: str, message: str) -> None:
        await self._send({"phone": phone, "kind": "alert", "message": message})
