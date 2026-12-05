"""What only Postgres can show about the stores: persistence, row locks, fresh reads, errors.

The behaviour the fakes share lives in test_store_contract.py.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sessionwarden.enums import SessionRevocationReason
from sessionwarden.rules import INITIAL_REFRESH_GENERATION
from sessionwarden.sqlalchemy.stores import (
    SqlAlchemySessionStore,
    SqlAlchemyUnitOfWork,
    SqlAlchemyUserStore,
)
from tests.sqlalchemy.models import (
    IntKeyUser,
    IntKeyUserSession,
    JoinedLoadUser,
    JoinedLoadUserSession,
)

EMAIL = "user@example.com"
OTHER_EMAIL = "other@example.com"
USERNAME = "user"
OTHER_USERNAME = "other"
STORED_HASH = "stored-password-hash"
CHANGED_HASH = "changed-password-hash"
REFRESH_TOKEN_HASH = "a" * 64
CHANGED_REFRESH_TOKEN_HASH = "b" * 64
NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
ONE_DAY = timedelta(days=1)
ONE_SECOND = timedelta(seconds=1)
# Postgres raises lock_not_available for a NOWAIT lock on a locked row
LOCK_NOT_AVAILABLE = "55P03"


@pytest.fixture
def user_store(db_session: AsyncSession) -> SqlAlchemyUserStore[IntKeyUser]:
    return SqlAlchemyUserStore(db_session, user_model=IntKeyUser, key_name="id")


@pytest.fixture
async def user(db_session: AsyncSession) -> IntKeyUser:
    user = IntKeyUser(email=EMAIL, username=USERNAME, hashed_password=STORED_HASH)
    db_session.add(user)
    await db_session.commit()
    return user


async def read_hash(session_factory: async_sessionmaker[AsyncSession], user_id: int) -> str:
    async with session_factory() as other_session:
        result = await other_session.execute(
            select(IntKeyUser.hashed_password).where(IntKeyUser.id == user_id)
        )
        return result.scalar_one()


class TestSqlAlchemyUserStore:
    class TestGetByKeyForUpdate:
        async def test_get_by_key_for_update_loaded_user_returns_fresh_hash(
            self,
            user_store: SqlAlchemyUserStore[IntKeyUser],
            db_session: AsyncSession,
            user: IntKeyUser,
        ):
            # Changed behind the loaded object, as another request would change the row
            await db_session.execute(
                update(IntKeyUser)
                .where(IntKeyUser.id == user.id)
                .values(hashed_password=CHANGED_HASH)
                .execution_options(synchronize_session=False)
            )
            assert user.hashed_password == STORED_HASH

            found_user = await user_store.get_by_key_for_update(user.id)

            assert found_user is user
            assert user.hashed_password == CHANGED_HASH

        async def test_get_by_key_for_update_holds_row_lock_until_commit(
            self,
            user_store: SqlAlchemyUserStore[IntKeyUser],
            db_session: AsyncSession,
            session_factory: async_sessionmaker[AsyncSession],
            user: IntKeyUser,
        ):
            await user_store.get_by_key_for_update(user.id)

            async with session_factory() as other_session:
                # FOR SHARE, the weakest lock the store's own must stop: a weaker store lock
                # would let it through, and two logins with it
                with pytest.raises(DBAPIError) as exc_info:
                    await other_session.execute(
                        select(IntKeyUser)
                        .where(IntKeyUser.id == user.id)
                        .with_for_update(read=True, nowait=True)
                    )
                assert exc_info.value.orig is not None
                assert getattr(exc_info.value.orig, "sqlstate", None) == LOCK_NOT_AVAILABLE

                await db_session.commit()
                await other_session.rollback()

                locked_after_commit = await other_session.execute(
                    select(IntKeyUser).where(IntKeyUser.id == user.id).with_for_update(nowait=True)
                )
                assert locked_after_commit.scalar_one().id == user.id

        # A foreign key check on a row that references the user takes FOR KEY SHARE on it
        async def test_get_by_key_for_update_leaves_row_open_to_key_share_lock(
            self,
            user_store: SqlAlchemyUserStore[IntKeyUser],
            session_factory: async_sessionmaker[AsyncSession],
            user: IntKeyUser,
        ):
            await user_store.get_by_key_for_update(user.id)

            async with session_factory() as other_session:
                key_shared = await other_session.execute(
                    select(IntKeyUser.id)
                    .where(IntKeyUser.id == user.id)
                    .with_for_update(read=True, key_share=True, nowait=True)
                )
                assert key_shared.scalar_one() == user.id

    class TestUpdate:
        async def test_update_then_commit_is_visible_to_other_session(
            self,
            user_store: SqlAlchemyUserStore[IntKeyUser],
            db_session: AsyncSession,
            session_factory: async_sessionmaker[AsyncSession],
            user: IntKeyUser,
        ):
            user.hashed_password = CHANGED_HASH

            await user_store.update(user)
            await SqlAlchemyUnitOfWork(db_session).commit()

            assert await read_hash(session_factory, user.id) == CHANGED_HASH

        async def test_update_taken_email_raises_integrity_error_from_update(
            self,
            user_store: SqlAlchemyUserStore[IntKeyUser],
            db_session: AsyncSession,
            user: IntKeyUser,
        ):
            other_user = IntKeyUser(
                email=OTHER_EMAIL, username=OTHER_USERNAME, hashed_password=STORED_HASH
            )
            db_session.add(other_user)
            await db_session.commit()
            other_user.email = EMAIL

            with pytest.raises(IntegrityError):
                await user_store.update(other_user)


class TestSqlAlchemyUnitOfWork:
    async def test_commit_change_is_visible_to_other_session(
        self,
        db_session: AsyncSession,
        session_factory: async_sessionmaker[AsyncSession],
        user: IntKeyUser,
    ):
        user.hashed_password = CHANGED_HASH
        await db_session.flush()

        await SqlAlchemyUnitOfWork(db_session).commit()

        assert await read_hash(session_factory, user.id) == CHANGED_HASH

    async def test_rollback_change_is_discarded(
        self,
        db_session: AsyncSession,
        session_factory: async_sessionmaker[AsyncSession],
        user: IntKeyUser,
    ):
        # Read before the rollback, which expires every loaded object, the key included
        user_id = user.id
        user.hashed_password = CHANGED_HASH
        await db_session.flush()

        await SqlAlchemyUnitOfWork(db_session).rollback()

        assert await read_hash(session_factory, user_id) == STORED_HASH

    async def test_has_pending_changes_committed_session_returns_false(
        self, db_session: AsyncSession, user: IntKeyUser
    ):
        assert not SqlAlchemyUnitOfWork(db_session).has_pending_changes()

    async def test_has_pending_changes_added_object_returns_true(
        self, db_session: AsyncSession, user: IntKeyUser
    ):
        db_session.add(
            IntKeyUser(email=OTHER_EMAIL, username=OTHER_USERNAME, hashed_password=STORED_HASH)
        )

        assert SqlAlchemyUnitOfWork(db_session).has_pending_changes()

    async def test_has_pending_changes_changed_field_returns_true(
        self, db_session: AsyncSession, user: IntKeyUser
    ):
        user.hashed_password = CHANGED_HASH

        assert SqlAlchemyUnitOfWork(db_session).has_pending_changes()

    async def test_has_pending_changes_field_set_to_same_value_returns_false(
        self, db_session: AsyncSession, user: IntKeyUser
    ):
        # The session lists the object as dirty all the same; nothing would be written
        user.hashed_password = STORED_HASH

        assert user in db_session.dirty
        assert not SqlAlchemyUnitOfWork(db_session).has_pending_changes()

    async def test_has_pending_changes_deleted_object_returns_true(
        self, db_session: AsyncSession, user: IntKeyUser
    ):
        await db_session.delete(user)

        assert SqlAlchemyUnitOfWork(db_session).has_pending_changes()

    async def test_has_pending_changes_flushed_change_returns_false(
        self, db_session: AsyncSession, user: IntKeyUser
    ):
        # The limit of the check: a change already sent to the database is no longer pending
        user.hashed_password = CHANGED_HASH
        await db_session.flush()

        assert not SqlAlchemyUnitOfWork(db_session).has_pending_changes()


@pytest.fixture
def session_store(
    db_session: AsyncSession,
) -> SqlAlchemySessionStore[IntKeyUserSession, IntKeyUser]:
    return SqlAlchemySessionStore(
        db_session,
        session_model=IntKeyUserSession,
        owner_name="user_id",
        user_model=IntKeyUser,
        user_key_name="id",
    )


@pytest.fixture
async def user_session(
    session_store: SqlAlchemySessionStore[IntKeyUserSession, IntKeyUser],
    db_session: AsyncSession,
    user: IntKeyUser,
) -> IntKeyUserSession:
    user_session = await session_store.create(
        session_id=uuid.uuid4(),
        user_key=user.id,
        user_agent=None,
        refresh_generation=INITIAL_REFRESH_GENERATION,
        refresh_token_hash=REFRESH_TOKEN_HASH,
        created_at=NOW - ONE_DAY,
        last_used_at=NOW - ONE_DAY,
        expires_at=NOW + ONE_DAY,
    )
    await db_session.commit()
    return user_session


async def read_session(
    session_factory: async_sessionmaker[AsyncSession], session_id: uuid.UUID
) -> IntKeyUserSession | None:
    async with session_factory() as other_session:
        result = await other_session.execute(
            select(IntKeyUserSession).where(IntKeyUserSession.id == session_id)
        )
        return result.scalar_one_or_none()


class TestSqlAlchemySessionStore:
    class TestCreate:
        async def test_create_then_commit_is_visible_to_other_session(
            self,
            session_factory: async_sessionmaker[AsyncSession],
            user: IntKeyUser,
            user_session: IntKeyUserSession,
        ):
            stored = await read_session(session_factory, user_session.id)

            assert stored is not None
            assert stored.user_id == user.id
            assert stored.refresh_token_hash == REFRESH_TOKEN_HASH
            # Read back with its time zone, as the service compares it with an aware now
            assert stored.expires_at == NOW + ONE_DAY
            assert stored.expires_at.utcoffset() is not None

    class TestGetByIdForUpdate:
        async def test_get_by_id_for_update_loaded_session_returns_fresh_hash(
            self,
            session_store: SqlAlchemySessionStore[IntKeyUserSession, IntKeyUser],
            db_session: AsyncSession,
            user_session: IntKeyUserSession,
        ):
            # Changed behind the loaded object, as a concurrent refresh would change the row
            await db_session.execute(
                update(IntKeyUserSession)
                .where(IntKeyUserSession.id == user_session.id)
                .values(refresh_token_hash=CHANGED_REFRESH_TOKEN_HASH)
                .execution_options(synchronize_session=False)
            )
            assert user_session.refresh_token_hash == REFRESH_TOKEN_HASH

            found = await session_store.get_by_id_for_update(user_session.id)

            assert found is user_session
            assert user_session.refresh_token_hash == CHANGED_REFRESH_TOKEN_HASH

        async def test_get_by_id_for_update_holds_row_lock_until_commit(
            self,
            session_store: SqlAlchemySessionStore[IntKeyUserSession, IntKeyUser],
            db_session: AsyncSession,
            session_factory: async_sessionmaker[AsyncSession],
            user_session: IntKeyUserSession,
        ):
            session_id = user_session.id
            await session_store.get_by_id_for_update(session_id)

            async with session_factory() as other_session:
                # FOR SHARE, the weakest lock the store's own must stop: a weaker store lock
                # would let it through, and two refreshes with it
                with pytest.raises(DBAPIError) as exc_info:
                    await other_session.execute(
                        select(IntKeyUserSession)
                        .where(IntKeyUserSession.id == session_id)
                        .with_for_update(read=True, nowait=True)
                    )
                assert getattr(exc_info.value.orig, "sqlstate", None) == LOCK_NOT_AVAILABLE

                await db_session.commit()
                await other_session.rollback()

                locked_after_commit = await other_session.execute(
                    select(IntKeyUserSession)
                    .where(IntKeyUserSession.id == session_id)
                    .with_for_update(nowait=True)
                )
                assert locked_after_commit.scalar_one().id == session_id

        # A foreign key check on a row that references the session takes FOR KEY SHARE on it
        async def test_get_by_id_for_update_leaves_row_open_to_key_share_lock(
            self,
            session_store: SqlAlchemySessionStore[IntKeyUserSession, IntKeyUser],
            session_factory: async_sessionmaker[AsyncSession],
            user_session: IntKeyUserSession,
        ):
            await session_store.get_by_id_for_update(user_session.id)

            async with session_factory() as other_session:
                key_shared = await other_session.execute(
                    select(IntKeyUserSession.id)
                    .where(IntKeyUserSession.id == user_session.id)
                    .with_for_update(read=True, key_share=True, nowait=True)
                )
                assert key_shared.scalar_one() == user_session.id

        # The session model loads its user through an inner join, whose row a plain FOR UPDATE
        # would lock as well
        async def test_get_by_id_for_update_joined_user_leaves_user_row_unlocked(
            self, db_session: AsyncSession, session_factory: async_sessionmaker[AsyncSession]
        ):
            member = JoinedLoadUser(email=EMAIL, hashed_password=STORED_HASH)
            db_session.add(member)
            await db_session.flush()
            member_session_store = SqlAlchemySessionStore(
                db_session,
                session_model=JoinedLoadUserSession,
                owner_name="member_id",
                user_model=JoinedLoadUser,
                user_key_name="id",
            )
            member_session = await member_session_store.create(
                session_id=uuid.uuid4(),
                user_key=member.id,
                user_agent=None,
                refresh_generation=INITIAL_REFRESH_GENERATION,
                refresh_token_hash=REFRESH_TOKEN_HASH,
                created_at=NOW - ONE_DAY,
                last_used_at=NOW - ONE_DAY,
                expires_at=NOW + ONE_DAY,
            )
            await db_session.commit()

            found = await member_session_store.get_by_id_for_update(member_session.id)

            assert found is member_session
            async with session_factory() as other_session:
                locked_member = await other_session.execute(
                    select(JoinedLoadUser.id)
                    .where(JoinedLoadUser.id == member.id)
                    .with_for_update(nowait=True)
                )
                assert locked_member.scalar_one() == member.id

    class TestRevokeActive:
        async def test_revoke_active_then_commit_is_visible_to_other_session(
            self,
            session_store: SqlAlchemySessionStore[IntKeyUserSession, IntKeyUser],
            db_session: AsyncSession,
            session_factory: async_sessionmaker[AsyncSession],
            user: IntKeyUser,
            user_session: IntKeyUserSession,
        ):
            await session_store.revoke_active(
                user.id, now=NOW, reason=SessionRevocationReason.PASSWORD_CHANGED
            )
            await db_session.commit()

            stored = await read_session(session_factory, user_session.id)
            assert stored is not None
            assert stored.revoked_at == NOW
            assert stored.revoked_reason == SessionRevocationReason.PASSWORD_CHANGED

    class TestDeleteExpiredSessions:
        async def test_delete_expired_sessions_then_commit_removes_row(
            self,
            session_store: SqlAlchemySessionStore[IntKeyUserSession, IntKeyUser],
            db_session: AsyncSession,
            session_factory: async_sessionmaker[AsyncSession],
            user: IntKeyUser,
            user_session: IntKeyUserSession,
        ):
            session_id = user_session.id

            await session_store.delete_expired_sessions(user.id, NOW + ONE_DAY + ONE_SECOND)
            await db_session.commit()

            assert await read_session(session_factory, session_id) is None


if TYPE_CHECKING:
    from sessionwarden.protocols import SessionStore, UnitOfWork, UserStore

    # Checked by mypy only: the stores satisfy the protocols the service is written against
    def _check_protocols(
        user_store: SqlAlchemyUserStore[IntKeyUser],
        session_store: SqlAlchemySessionStore[IntKeyUserSession, IntKeyUser],
        unit_of_work: SqlAlchemyUnitOfWork,
    ) -> None:
        _user_store: UserStore[IntKeyUser, Any] = user_store
        _session_store: SessionStore[IntKeyUserSession, IntKeyUser, Any] = session_store
        _unit_of_work: UnitOfWork = unit_of_work
