"""Internal delivery bridge: provider credentials stay in the AUTH process."""

from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from auth import channels, deps
from auth.db.session import get_auth_session
from auth.router_read import _require_internal_token

router = APIRouter(
    prefix="/auth/internal/messages",
    tags=["auth-internal"],
    dependencies=[Depends(_require_internal_token)],
)


class CodeIn(BaseModel):
    channel: Literal["email", "phone"]
    contact: str = Field(min_length=1, max_length=320)
    code: str = Field(min_length=1, max_length=16)


class MagicLinkIn(BaseModel):
    email: str = Field(min_length=1, max_length=320)
    link: str = Field(min_length=1, max_length=4096)


@router.post("/code")
async def send_code(body: CodeIn) -> dict[str, bool]:
    await channels.CHANNELS[body.channel].send_code(body.contact, body.code)
    return {"ok": True}


@router.post("/magic-link")
async def send_magic_link(body: MagicLinkIn) -> dict[str, bool]:
    await deps.get_email_provider().send_magic_link(body.email, body.link)
    return {"ok": True}


class ContactVerificationIn(BaseModel):
    user_id: str
    contact_id: str
    channel: Literal["email", "phone"]
    contact: str = Field(min_length=1, max_length=300)
    code: str | None = Field(default=None, pattern=r"^\d{6}$")


@router.post("/contact-verification")
async def contact_verification(
    body: ContactVerificationIn, db: AsyncSession = Depends(get_auth_session)
) -> dict[str, bool]:
    import hashlib

    from auth.service_verify import check_code_rate_limit

    channel = channels.CHANNELS[body.channel]
    # Purpose binds the proof to the account, exact contact and current record.
    purpose = (
        "ct:"
        + hashlib.sha256(
            f"{body.user_id}:{body.contact_id}:{body.contact}".encode()
        ).hexdigest()[:32]
    )
    await check_code_rate_limit(
        f"contact:{'verify' if body.code else 'send'}:{body.user_id}",
        max_count=10 if body.code else 3,
        window=600,
    )
    if body.code:
        await channel.consume_code(db, body.contact, body.code, purpose)
    else:
        code, _ = await channel.create_verification(db, body.contact, purpose)
        from auth.bus.topics import RKEY_SEND_CODE
        from auth.db.outbox import enqueue_outbox

        queued = await enqueue_outbox(
            db,
            RKEY_SEND_CODE,
            {"fn": "send_code", "args": [body.channel, body.contact, code]},
        )
        if not queued:
            await channel.send_code(body.contact, code)
    return {"ok": True}
