"""Internal, paginated identity export for the frozen Tinode migration tool."""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.chat_identity import bare_uid
from auth.db.session import get_auth_session
from auth.models import TinodeLink
from auth.router_read import _require_internal_token

router = APIRouter(prefix="/auth/internal/chat", tags=["chat-migration"])


@router.get("/account-links/export")
async def export_links(
    after: uuid.UUID | None = None,
    limit: int = Query(500, ge=1, le=1000),
    _auth: None = Depends(_require_internal_token),
    db: AsyncSession = Depends(get_auth_session),
) -> dict[str, object]:
    stmt = select(TinodeLink).order_by(TinodeLink.user_id).limit(limit)
    if after is not None:
        stmt = stmt.where(TinodeLink.user_id > after)
    rows = list((await db.scalars(stmt)).all())
    return {"links": {f"usr{bare_uid(row.tinode_uid)}": str(row.user_id) for row in rows},
            "next": str(rows[-1].user_id) if len(rows) == limit else None}
