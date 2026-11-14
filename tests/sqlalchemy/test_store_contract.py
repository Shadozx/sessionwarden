"""One set of tests for the stores, run against the fakes and against Postgres.

The service unit tests run on the fakes in tests/fakes.py, which copy the semantics of the SQL
by hand. These tests hold both to the same behaviour: a fake that drifts from the SQL fails
here rather than leaving the service tests green against something the database does not do.
Only what the fakes imitate is here; locks, transactions and persistence across sessions are
tested on Postgres alone, in test_stores.py.
"""

import itertools
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from sessionwarden.protocols import UserStore
from sessionwarden.sqlalchemy.stores import SqlAlchemyUserStore
from tests.fakes import FakeUser, FakeUserStore
from tests.sqlalchemy.models import IntKeyUser, UuidKeyUser

EMAIL = "user@example.com"
OTHER_EMAIL = "other@example.com"
STORED_HASH = "stored-password-hash"
CHANGED_HASH = "changed-password-hash"
PASSWORD_CHANGED_AT = datetime(2026, 1, 1, 12, tzinfo=UTC)

BACKENDS = ["fake", "postgres_int_key", "postgres_uuid_key"]


@dataclass
class UserStoreCase:
    user_store: UserStore[Any, Any]
    add_user: Callable[[str], Awaitable[Any]]
    unknown_key: Any


def fake_user_store_case() -> UserStoreCase:
    user_store = FakeUserStore()
    keys = itertools.count(1)

    async def add_user(email: str) -> FakeUser:
        user = FakeUser(
            pk=next(keys),
            email=email,
            hashed_password=STORED_HASH,
            password_changed_at=PASSWORD_CHANGED_AT,
        )
        user_store.users[user.pk] = user
        return user

    return UserStoreCase(user_store=user_store, add_user=add_user, unknown_key=0)


def postgres_user_store_case(db_session: AsyncSession, backend: str) -> UserStoreCase:
    if backend == "postgres_int_key":
        user_store: SqlAlchemyUserStore[Any] = SqlAlchemyUserStore(
            db_session, user_model=IntKeyUser, key_name="id"
        )
        names = itertools.count(1)

        async def add_user(email: str) -> Any:
            user = IntKeyUser(
                email=email, username=f"user-{next(names)}", hashed_password=STORED_HASH
            )
            db_session.add(user)
            await db_session.flush()
            return user

        return UserStoreCase(user_store=user_store, add_user=add_user, unknown_key=0)

    uuid_user_store: SqlAlchemyUserStore[Any] = SqlAlchemyUserStore(
        db_session, user_model=UuidKeyUser, key_name="pk"
    )

    async def add_uuid_user(email: str) -> Any:
        user = UuidKeyUser(email=email, hashed_password=STORED_HASH)
        db_session.add(user)
        await db_session.flush()
        return user

    return UserStoreCase(
        user_store=uuid_user_store, add_user=add_uuid_user, unknown_key=uuid.uuid4()
    )


@pytest.fixture(params=BACKENDS)
def user_store_case(request: pytest.FixtureRequest) -> UserStoreCase:
    if request.param == "fake":
        return fake_user_store_case()

    # Asked for only here, so the fake runs without starting the Postgres container
    db_session: AsyncSession = request.getfixturevalue("db_session")
    return postgres_user_store_case(db_session, request.param)


class TestUserStoreContract:
    class TestKeyOf:
        async def test_key_of_returns_key_the_user_is_found_by(
            self, user_store_case: UserStoreCase
        ):
            user = await user_store_case.add_user(EMAIL)

            key = user_store_case.user_store.key_of(user)

            assert await user_store_case.user_store.get_by_key(key) is user

    class TestGetByKey:
        async def test_get_by_key_unknown_key_returns_none(self, user_store_case: UserStoreCase):
            await user_store_case.add_user(EMAIL)

            assert await user_store_case.user_store.get_by_key(user_store_case.unknown_key) is None

    class TestGetByEmail:
        async def test_get_by_email_known_email_returns_that_user(
            self, user_store_case: UserStoreCase
        ):
            user = await user_store_case.add_user(EMAIL)
            await user_store_case.add_user(OTHER_EMAIL)

            assert await user_store_case.user_store.get_by_email(EMAIL) is user

        async def test_get_by_email_unknown_email_returns_none(
            self, user_store_case: UserStoreCase
        ):
            await user_store_case.add_user(EMAIL)

            assert await user_store_case.user_store.get_by_email(OTHER_EMAIL) is None

        # Normalizing is the service's job; the store compares the address as given
        async def test_get_by_email_other_case_returns_none(self, user_store_case: UserStoreCase):
            await user_store_case.add_user(EMAIL)

            assert await user_store_case.user_store.get_by_email(EMAIL.upper()) is None

    class TestGetByKeyForUpdate:
        async def test_get_by_key_for_update_known_key_returns_same_user(
            self, user_store_case: UserStoreCase
        ):
            user = await user_store_case.add_user(EMAIL)
            key = user_store_case.user_store.key_of(user)

            assert await user_store_case.user_store.get_by_key_for_update(key) is user

        async def test_get_by_key_for_update_unknown_key_returns_none(
            self, user_store_case: UserStoreCase
        ):
            unknown_key = user_store_case.unknown_key

            assert await user_store_case.user_store.get_by_key_for_update(unknown_key) is None

    class TestUpdate:
        async def test_update_changed_hash_found_by_key_with_new_hash(
            self, user_store_case: UserStoreCase
        ):
            user = await user_store_case.add_user(EMAIL)
            user.hashed_password = CHANGED_HASH

            await user_store_case.user_store.update(user)

            key = user_store_case.user_store.key_of(user)
            found_user = await user_store_case.user_store.get_by_key_for_update(key)
            assert found_user is not None
            assert found_user.hashed_password == CHANGED_HASH
