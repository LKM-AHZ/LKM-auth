"""Mint Centrifugo identities without a Tinode round trip or business DB access."""

import datetime
import time

import jwt
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from auth.chat_identity import bare_uid, ensure_chat_account, get_active_ban
from auth.config import settings
from auth.contracts import CurrentUser
from auth.db.session import get_auth_session
from auth.deps import get_current_user
from auth.err import BizError, CommonErr
from auth.secrets import reveal

router = APIRouter(prefix="/auth/centrifugo", tags=["chat-identity"])


class ConnectIn(BaseModel):
    device_id: str | None = Field(default=None, min_length=1, max_length=128)


@router.post("/connect-token")
async def connect_token(
    body: ConnectIn,
    cur: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    if settings.chat_transport != "centrifugo":
        raise BizError(CommonErr.UNAVAILABLE, "Chat transport not enabled")
    if await get_active_ban(db, cur.id):
        raise BizError(CommonErr.FORBIDDEN, "Chat account is banned")
    secret = reveal(settings.centrifugo_token_secret)
    if len(secret) < 32:
        raise BizError(CommonErr.UNAVAILABLE, "Connection signing key missing")
    link = await ensure_chat_account(db, cur.id)
    now = int(time.time())
    expiry = now + 300
    account_id = f"usr{bare_uid(link.tinode_uid)}"
    token = jwt.encode({"sub": str(cur.id), "iat": now, "exp": expiry,
        "channels": [f"user:{cur.id}"], "info": {"account_id": account_id, "device_id": body.device_id}},
        secret, algorithm="HS256")
    return {"token": token, "account_id": account_id, "user_id": str(cur.id),
            "expires_at": datetime.datetime.fromtimestamp(expiry, datetime.UTC).isoformat()}
