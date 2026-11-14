"""What only Postgres can show about the stores: persistence, row locks, fresh reads, errors.

The behaviour the fakes share lives in test_store_contract.py.
"""

from typing import TYPE_CHECKING, Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sessionwarden.sqlalchemy.stores import SqlAlchemyUnitOfWork, SqlAlchemyUserStore
from tests.sqlalchemy.models import IntKeyUser

EMAIL = "user@example.com"
OTHER_EMAIL = "other@example.com"
USERNAME = "user"
OTHER_USERNAME = "other"
STORED_HASH = "stored-password-hash"
CHANGED_HASH = "changed-password-hash"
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
                with pytest.raises(DBAPIError) as exc_info:
                    await other_session.execute(
                        select(IntKeyUser)
                        .where(IntKeyUser.id == user.id)
                        .with_for_update(nowait=True)
                    )
                assert exc_info.value.orig is not None
                assert getattr(exc_info.value.orig, "sqlstate", None) == LOCK_NOT_AVAILABLE

                await db_session.commit()
                await other_session.rollback()

                locked_after_commit = await other_session.execute(
                    select(IntKeyUser).where(IntKeyUser.id == user.id).with_for_update(nowait=True)
                )
                assert locked_after_commit.scalar_one().id == user.id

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


if TYPE_CHECKING:
    from sessionwarden.protocols import UnitOfWork, UserStore

    # Checked by mypy only: the stores satisfy the protocols the service is written against
    def _check_protocols(
        user_store: SqlAlchemyUserStore[IntKeyUser], unit_of_work: SqlAlchemyUnitOfWork
    ) -> None:
        _user_store: UserStore[IntKeyUser, Any] = user_store
        _unit_of_work: UnitOfWork = unit_of_work
