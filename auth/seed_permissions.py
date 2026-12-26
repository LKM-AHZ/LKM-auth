"""Idempotent seeding of the default role grants.

Runs after the auth schema is ready (see ``auth.main._init_auth_db_with_retry``).
``ON CONFLICT DO NOTHING`` keeps operator edits and disabled rows intact across
restarts, mirroring the service-side seed this replaces.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from auth.db.session import new_auth_session
from auth.models import RolePermission
from auth.permissions import DEFAULT_GRANTS

_session_factory: Callable[[], Awaitable[AsyncSession]] = new_auth_session


async def seed_permission_grants(db: AsyncSession | None = None) -> int:
    """Insert missing default grants; return the number of new rows.

    The optional ``db`` is a test seam: when supplied the caller owns the
    transaction and the session is left open.
    """
    owns_session = db is None
    if db is None:
        db = await _session_factory()

    rows = [
        {"role_name": role, "permission": permission, "enabled": True}
        for role, permissions in DEFAULT_GRANTS.items()
        for permission in permissions
    ]
    try:
        if not rows:
            return 0
        stmt = (
            pg_insert(RolePermission)
            .values(rows)
            .on_conflict_do_nothing(
                index_elements=[RolePermission.role_name, RolePermission.permission]
            )
        )
        result = await db.execute(stmt)
        imported = max(getattr(result, "rowcount", 0) or 0, 0)
        if owns_session:
            await db.commit()
        else:
            await db.flush()
        return imported
    except Exception:
        if owns_session:
            await db.rollback()
        raise
    finally:
        if owns_session:
            await db.close()
