"""Internal delivery bridge: provider credentials stay in the AUTH process."""

from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from auth import channels, deps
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
