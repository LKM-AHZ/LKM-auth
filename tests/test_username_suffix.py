"""注册撞名时 @用户名自动追加数字后缀。"""

from auth.models import User
from auth.schemas import UserRegLocal
from auth.service_auth import (
    consume_pending_normal_registration,
    register_local,
    store_pending_normal_registration,
)
from auth.service_verify import create_email_verification
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


async def test_local_registration_suffixes_taken_username(
    auth_db: AsyncSession,
) -> None:
    first = await register_local(
        auth_db, UserRegLocal(username="alice", password="secret123456")
    )
    second = await register_local(
        auth_db, UserRegLocal(username="alice", password="another123456")
    )

    usernames = list(
        (
            await auth_db.scalars(
                select(User.username)
                .where(User.username.like("alice%"))
                .order_by(User.username)
            )
        ).all()
    )
    assert usernames == ["alice", "alice1"]
    assert str(second["user_id"]) != str(first["user_id"])


async def test_normal_registration_suffixes_username_for_new_contact(
    auth_db: AsyncSession,
) -> None:
    await register_local(
        auth_db, UserRegLocal(username="bob", password="secret123456")
    )
    code, _ = await create_email_verification(
        auth_db, "bob@example.com", "register"
    )
    txn = await store_pending_normal_registration(
        auth_db, "bob", "newpass123456", "bob@example.com", None
    )

    result = await consume_pending_normal_registration(auth_db, txn, email_code=code)

    user = (
        await auth_db.scalars(select(User).where(User.username == "bob1"))
    ).one()
    assert user.email == "bob@example.com"
    assert str(result["user_id"]) == str(user.id)


async def test_username_suffix_respects_column_limit(auth_db: AsyncSession) -> None:
    base = "a" * 100
    await register_local(auth_db, UserRegLocal(username=base, password="secret123456"))
    await register_local(auth_db, UserRegLocal(username=base, password="another123456"))

    suffixed = (
        await auth_db.scalars(select(User.username).where(User.username != base))
    ).one()
    assert suffixed == "a" * 99 + "1"
    assert len(suffixed) == 100
