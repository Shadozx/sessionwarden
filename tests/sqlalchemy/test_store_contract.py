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
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from sessionwarden.enums import SessionRevocationReason
from sessionwarden.protocols import SessionStore, UserStore
from sessionwarden.rules import INITIAL_REFRESH_GENERATION
from sessionwarden.sqlalchemy.stores import SqlAlchemySessionStore, SqlAlchemyUserStore
from tests.fakes import FakeSessionStore, FakeUser, FakeUserStore
from tests.sqlalchemy.models import IntKeyUser, IntKeyUserSession, UuidKeyUser, UuidKeyUserSession

EMAIL = "user@example.com"
OTHER_EMAIL = "other@example.com"
STORED_HASH = "stored-password-hash"
CHANGED_HASH = "changed-password-hash"
REFRESH_TOKEN_HASH = "a" * 64
CHANGED_REFRESH_TOKEN_HASH = "b" * 64
USER_AGENT = "contract-test-agent"
NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
ONE_DAY = timedelta(days=1)
ONE_SECOND = timedelta(seconds=1)
EARLIER_REVOCATION = NOW - ONE_DAY
REASON = SessionRevocationReason.PASSWORD_CHANGED

BACKENDS = ["fake", "postgres_int_key", "postgres_uuid_key"]


@dataclass
class StoreCase:
    user_store: UserStore[Any, Any]
    session_store: SessionStore[Any, Any, Any]
    add_user: Callable[[str], Awaitable[Any]]
    delete_user: Callable[[Any], Awaitable[None]]
    unknown_key: Any


def fake_store_case() -> StoreCase:
    user_store = FakeUserStore()
    keys = itertools.count(1)

    async def add_user(email: str) -> FakeUser:
        user = FakeUser(
            pk=next(keys), email=email, hashed_password=STORED_HASH, password_changed_at=NOW
        )
        user_store.users[user.pk] = user
        return user

    async def delete_user(user: FakeUser) -> None:
        del user_store.users[user.pk]

    return StoreCase(
        user_store=user_store,
        session_store=FakeSessionStore(user_store),
        add_user=add_user,
        delete_user=delete_user,
        unknown_key=0,
    )


def postgres_store_case(db_session: AsyncSession, backend: str) -> StoreCase:
    usernames = itertools.count(1)

    def make_int_user(email: str) -> IntKeyUser:
        return IntKeyUser(
            email=email, username=f"user-{next(usernames)}", hashed_password=STORED_HASH
        )

    def make_uuid_user(email: str) -> UuidKeyUser:
        return UuidKeyUser(email=email, hashed_password=STORED_HASH)

    shapes: dict[str, tuple[Any, ...]] = {
        "postgres_int_key": (IntKeyUser, "id", IntKeyUserSession, "user_id", make_int_user, 0),
        "postgres_uuid_key": (
            UuidKeyUser,
            "pk",
            UuidKeyUserSession,
            "owner_pk",
            make_uuid_user,
            uuid.uuid4(),
        ),
    }
    user_model, key_name, session_model, owner_name, make_user, unknown_key = shapes[backend]

    async def add_user(email: str) -> Any:
        user = make_user(email)
        db_session.add(user)
        await db_session.flush()
        return user

    async def delete_user(user: Any) -> None:
        # The foreign key cascades, as the application declares it
        await db_session.delete(user)
        await db_session.flush()

    return StoreCase(
        user_store=SqlAlchemyUserStore(db_session, user_model=user_model, key_name=key_name),
        session_store=SqlAlchemySessionStore(
            db_session,
            session_model=session_model,
            owner_name=owner_name,
            user_model=user_model,
            user_key_name=key_name,
        ),
        add_user=add_user,
        delete_user=delete_user,
        unknown_key=unknown_key,
    )


@pytest.fixture(params=BACKENDS)
def store_case(request: pytest.FixtureRequest) -> StoreCase:
    if request.param == "fake":
        return fake_store_case()

    # Asked for only here, so the fake runs without starting the Postgres container
    db_session: AsyncSession = request.getfixturevalue("db_session")
    return postgres_store_case(db_session, request.param)


class TestUserStoreContract:
    class TestKeyOf:
        async def test_key_of_returns_key_the_user_is_found_by(self, store_case: StoreCase):
            user = await store_case.add_user(EMAIL)

            key = store_case.user_store.key_of(user)

            assert await store_case.user_store.get_by_key(key) is user

    class TestGetByKey:
        async def test_get_by_key_unknown_key_returns_none(self, store_case: StoreCase):
            await store_case.add_user(EMAIL)

            assert await store_case.user_store.get_by_key(store_case.unknown_key) is None

    class TestGetByEmail:
        async def test_get_by_email_known_email_returns_that_user(self, store_case: StoreCase):
            user = await store_case.add_user(EMAIL)
            await store_case.add_user(OTHER_EMAIL)

            assert await store_case.user_store.get_by_email(EMAIL) is user

        async def test_get_by_email_unknown_email_returns_none(self, store_case: StoreCase):
            await store_case.add_user(EMAIL)

            assert await store_case.user_store.get_by_email(OTHER_EMAIL) is None

        # Normalizing is the service's job; the store compares the address as given
        async def test_get_by_email_other_case_returns_none(self, store_case: StoreCase):
            await store_case.add_user(EMAIL)

            assert await store_case.user_store.get_by_email(EMAIL.upper()) is None

    class TestGetByKeyForUpdate:
        async def test_get_by_key_for_update_known_key_returns_same_user(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            key = store_case.user_store.key_of(user)

            assert await store_case.user_store.get_by_key_for_update(key) is user

        async def test_get_by_key_for_update_unknown_key_returns_none(self, store_case: StoreCase):
            unknown_key = store_case.unknown_key

            assert await store_case.user_store.get_by_key_for_update(unknown_key) is None

    class TestUpdate:
        async def test_update_changed_hash_found_by_key_with_new_hash(self, store_case: StoreCase):
            user = await store_case.add_user(EMAIL)
            user.hashed_password = CHANGED_HASH

            await store_case.user_store.update(user)

            key = store_case.user_store.key_of(user)
            found_user = await store_case.user_store.get_by_key_for_update(key)
            assert found_user is not None
            assert found_user.hashed_password == CHANGED_HASH


async def add_session(
    store_case: StoreCase,
    user: Any,
    *,
    last_used_at: datetime = NOW - ONE_DAY,
    expires_at: datetime = NOW + ONE_DAY,
) -> Any:
    return await store_case.session_store.create(
        session_id=uuid.uuid4(),
        user_key=store_case.user_store.key_of(user),
        user_agent=USER_AGENT,
        refresh_generation=INITIAL_REFRESH_GENERATION,
        refresh_token_hash=REFRESH_TOKEN_HASH,
        created_at=NOW - ONE_DAY,
        last_used_at=last_used_at,
        expires_at=expires_at,
    )


async def revoke(store_case: StoreCase, user_session: Any) -> None:
    user_session.revoked_at = EARLIER_REVOCATION
    user_session.revoked_reason = SessionRevocationReason.LOGOUT
    await store_case.session_store.update(user_session)


async def expire(store_case: StoreCase, user_session: Any) -> None:
    user_session.expires_at = NOW - ONE_SECOND
    await store_case.session_store.update(user_session)


async def expire_now(store_case: StoreCase, user_session: Any) -> None:
    user_session.expires_at = NOW
    await store_case.session_store.update(user_session)


# Sessions that are no longer active, though only the expired one may be deleted
INACTIVE_STATES = [
    pytest.param(revoke, id="revoked"),
    pytest.param(expire, id="expired"),
    pytest.param(expire_now, id="expiring_now"),
]

SessionState = Callable[[StoreCase, Any], Awaitable[None]]


def revocation_of(user_session: Any) -> tuple[Any, Any]:
    return user_session.revoked_at, user_session.revoked_reason


class TestSessionStoreContract:
    class TestCreate:
        async def test_create_returns_session_of_user_with_given_fields(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)

            user_session = await add_session(store_case, user)

            assert store_case.session_store.user_key_of(user_session) == (
                store_case.user_store.key_of(user)
            )
            assert user_session.user_agent == USER_AGENT
            assert user_session.refresh_token_hash == REFRESH_TOKEN_HASH
            assert user_session.refresh_generation == INITIAL_REFRESH_GENERATION
            assert user_session.created_at == NOW - ONE_DAY
            assert user_session.last_used_at == NOW - ONE_DAY
            assert user_session.expires_at == NOW + ONE_DAY
            assert user_session.previous_refresh_token_hash is None
            assert user_session.rotated_at is None
            assert revocation_of(user_session) == (None, None)
            found = await store_case.session_store.get_by_id_for_update(user_session.id)
            assert found is user_session

    class TestUpdate:
        async def test_update_rotated_hash_found_with_new_hash(self, store_case: StoreCase):
            user_session = await add_session(store_case, await store_case.add_user(EMAIL))
            user_session.previous_refresh_token_hash = user_session.refresh_token_hash
            user_session.refresh_token_hash = CHANGED_REFRESH_TOKEN_HASH
            user_session.rotated_at = NOW

            await store_case.session_store.update(user_session)

            found = await store_case.session_store.get_by_id_for_update(user_session.id)
            assert found is not None
            assert found.refresh_token_hash == CHANGED_REFRESH_TOKEN_HASH
            assert found.previous_refresh_token_hash == REFRESH_TOKEN_HASH
            assert found.rotated_at == NOW

    class TestGetById:
        @pytest.mark.parametrize("make_state", INACTIVE_STATES)
        async def test_get_by_id_inactive_session_returns_it(
            self, store_case: StoreCase, make_state: SessionState
        ):
            # The service decides what an inactive session means, so the store still returns it
            user_session = await add_session(store_case, await store_case.add_user(EMAIL))
            await make_state(store_case, user_session)

            assert await store_case.session_store.get_by_id(user_session.id) is user_session

        async def test_get_by_id_unknown_id_returns_none(self, store_case: StoreCase):
            await add_session(store_case, await store_case.add_user(EMAIL))

            assert await store_case.session_store.get_by_id(uuid.uuid4()) is None

    class TestGetByIdForUpdate:
        @pytest.mark.parametrize("make_state", INACTIVE_STATES)
        async def test_get_by_id_for_update_inactive_session_returns_it(
            self, store_case: StoreCase, make_state: SessionState
        ):
            # The service decides what an inactive session means, so the store still returns it
            user_session = await add_session(store_case, await store_case.add_user(EMAIL))
            await make_state(store_case, user_session)

            assert await store_case.session_store.get_by_id_for_update(user_session.id) is (
                user_session
            )

        async def test_get_by_id_for_update_unknown_id_returns_none(self, store_case: StoreCase):
            await add_session(store_case, await store_case.add_user(EMAIL))

            assert await store_case.session_store.get_by_id_for_update(uuid.uuid4()) is None

    class TestGetActiveWithUser:
        async def test_get_active_with_user_active_session_returns_session_and_user(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            user_session = await add_session(store_case, user)

            found = await store_case.session_store.get_active_with_user(user_session.id, NOW)

            assert found is not None
            found_session, found_user = found
            assert found_session is user_session
            assert found_user is user

        @pytest.mark.parametrize("make_state", INACTIVE_STATES)
        async def test_get_active_with_user_inactive_session_returns_none(
            self, store_case: StoreCase, make_state: SessionState
        ):
            user_session = await add_session(store_case, await store_case.add_user(EMAIL))
            await make_state(store_case, user_session)

            assert await store_case.session_store.get_active_with_user(user_session.id, NOW) is None

        async def test_get_active_with_user_unknown_id_returns_none(self, store_case: StoreCase):
            await add_session(store_case, await store_case.add_user(EMAIL))

            assert await store_case.session_store.get_active_with_user(uuid.uuid4(), NOW) is None

        async def test_get_active_with_user_deleted_user_returns_none(self, store_case: StoreCase):
            user = await store_case.add_user(EMAIL)
            user_session = await add_session(store_case, user)
            session_id = user_session.id

            await store_case.delete_user(user)

            assert await store_case.session_store.get_active_with_user(session_id, NOW) is None

    class TestGetActiveByUser:
        async def test_get_active_by_user_returns_only_own_active_sessions(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            active = await add_session(store_case, user)
            for make_state in (revoke, expire, expire_now):
                await make_state(store_case, await add_session(store_case, user))
            await add_session(store_case, await store_case.add_user(OTHER_EMAIL))

            sessions = await store_case.session_store.get_active_by_user(
                store_case.user_store.key_of(user), NOW, limit=10, offset=0
            )

            assert list(sessions) == [active]

        async def test_get_active_by_user_orders_most_recently_used_first(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            oldest = await add_session(store_case, user, last_used_at=NOW - ONE_DAY)
            newest = await add_session(store_case, user, last_used_at=NOW - ONE_SECOND)
            middle = await add_session(store_case, user, last_used_at=NOW - ONE_DAY / 2)

            sessions = await store_case.session_store.get_active_by_user(
                store_case.user_store.key_of(user), NOW, limit=10, offset=0
            )

            assert list(sessions) == [newest, middle, oldest]

        async def test_get_active_by_user_equal_last_used_at_pages_by_id(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            sessions = [await add_session(store_case, user) for _ in range(5)]
            by_id_descending = sorted(
                sessions, key=lambda user_session: user_session.id, reverse=True
            )
            user_key = store_case.user_store.key_of(user)

            pages = [
                list(
                    await store_case.session_store.get_active_by_user(
                        user_key, NOW, limit=2, offset=offset
                    )
                )
                for offset in (0, 2, 4)
            ]

            assert pages == [by_id_descending[0:2], by_id_descending[2:4], by_id_descending[4:]]

    class TestRevokeActive:
        async def test_revoke_active_revokes_every_active_session_and_returns_count(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            sessions = [await add_session(store_case, user) for _ in range(2)]

            revoked_count = await store_case.session_store.revoke_active(
                store_case.user_store.key_of(user), now=NOW, reason=REASON
            )

            assert revoked_count == len(sessions)
            # The sessions already loaded see the revocation too
            assert [revocation_of(user_session) for user_session in sessions] == [(NOW, REASON)] * 2

        async def test_revoke_active_keeps_other_users_and_inactive_sessions(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            untouched = []
            for make_state in (revoke, expire, expire_now):
                user_session = await add_session(store_case, user)
                await make_state(store_case, user_session)
                untouched.append(user_session)
            untouched.append(await add_session(store_case, await store_case.add_user(OTHER_EMAIL)))
            original = [revocation_of(user_session) for user_session in untouched]

            revoked_count = await store_case.session_store.revoke_active(
                store_case.user_store.key_of(user), now=NOW, reason=REASON
            )

            assert revoked_count == 0
            assert [revocation_of(user_session) for user_session in untouched] == original

    class TestRevokeActiveExcept:
        async def test_revoke_active_except_keeps_given_session_and_returns_count(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            kept = await add_session(store_case, user)
            others = [await add_session(store_case, user) for _ in range(2)]

            revoked_count = await store_case.session_store.revoke_active_except(
                store_case.user_store.key_of(user), keep_session_id=kept.id, now=NOW, reason=REASON
            )

            assert revoked_count == len(others)
            assert [revocation_of(user_session) for user_session in others] == [(NOW, REASON)] * 2
            assert revocation_of(kept) == (None, None)

        async def test_revoke_active_except_keeps_other_users_and_inactive_sessions(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            kept = await add_session(store_case, user)
            untouched = []
            for make_state in (revoke, expire, expire_now):
                user_session = await add_session(store_case, user)
                await make_state(store_case, user_session)
                untouched.append(user_session)
            untouched.append(await add_session(store_case, await store_case.add_user(OTHER_EMAIL)))
            original = [revocation_of(user_session) for user_session in untouched]

            revoked_count = await store_case.session_store.revoke_active_except(
                store_case.user_store.key_of(user), keep_session_id=kept.id, now=NOW, reason=REASON
            )

            assert revoked_count == 0
            assert [revocation_of(user_session) for user_session in untouched] == original

    class TestDeleteExpiredSessions:
        async def test_delete_expired_sessions_removes_only_sessions_expired_before_now(
            self, store_case: StoreCase
        ):
            user = await store_case.add_user(EMAIL)
            expired = await add_session(store_case, user)
            await expire(store_case, expired)
            expiring_now = await add_session(store_case, user)
            await expire_now(store_case, expiring_now)
            revoked = await add_session(store_case, user)
            await revoke(store_case, revoked)
            active = await add_session(store_case, user)
            other_users_expired = await add_session(
                store_case, await store_case.add_user(OTHER_EMAIL)
            )
            await expire(store_case, other_users_expired)
            expired_id = expired.id

            await store_case.session_store.delete_expired_sessions(
                store_case.user_store.key_of(user), NOW
            )

            assert await store_case.session_store.get_by_id_for_update(expired_id) is None
            for kept in (expiring_now, revoked, active, other_users_expired):
                assert await store_case.session_store.get_by_id_for_update(kept.id) is kept
