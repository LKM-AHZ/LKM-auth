"""SMTP email transport; blocking network I/O runs outside the event loop."""

import asyncio
import smtplib
import ssl
from email.message import EmailMessage

from auth.config import Settings
from auth.providers.base import EmailProvider
from auth.secrets import reveal


class SmtpEmailProvider(EmailProvider):
    def __init__(self, config: Settings) -> None:
        self.config = config
        if not config.smtp_host or not config.smtp_from:
            raise RuntimeError("SMTP requires LKM_SMTP_HOST and LKM_SMTP_FROM")

    def _send(self, recipient: str, subject: str, body: str) -> None:
        config = self.config
        message = EmailMessage()
        message["From"] = config.smtp_from
        message["To"] = recipient
        message["Subject"] = subject
        message.set_content(body)
        context = ssl.create_default_context()
        if config.smtp_security == "ssl":
            client = smtplib.SMTP_SSL(
                config.smtp_host,
                config.smtp_port,
                timeout=config.smtp_timeout_s,
                context=context,
            )
        else:
            client = smtplib.SMTP(
                config.smtp_host, config.smtp_port, timeout=config.smtp_timeout_s
            )
        with client:
            if config.smtp_security == "starttls":
                client.starttls(context=context)
            if config.smtp_username:
                client.login(config.smtp_username, reveal(config.smtp_password))
            refused = client.send_message(message)
            if refused:
                raise RuntimeError("SMTP recipient rejected")

    async def _deliver(self, recipient: str, subject: str, body: str) -> None:
        try:
            await asyncio.to_thread(self._send, recipient, subject, body)
        except (OSError, smtplib.SMTPException, ValueError):
            # SMTP exceptions may contain the full message or server echo.
            raise RuntimeError("SMTP delivery failed") from None

    async def send_code(self, email: str, code: str) -> None:
        await self._deliver(
            email, "LKM 验证码", f"您的验证码是：{code}。请勿向他人透露。"
        )

    async def send_magic_link(self, email: str, link: str) -> None:
        await self._deliver(
            email,
            "LKM 登录链接",
            f"请打开以下链接继续：\n{link}\n如非本人操作，请忽略。",
        )

    async def send_alert(self, email: str, message: str) -> None:
        await self._deliver(email, "LKM 安全提醒", message)
