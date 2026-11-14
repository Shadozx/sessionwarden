"""The storage behind AuthService, on the application's AsyncSession and its own models.

The stores implement the protocols of sessionwarden.protocols with the SQL the source ran
before the extraction. They take the attribute names of the user key and of the session's
link to it, so they rely on no particular names. The application never builds them itself:
build_auth_service does.
"""

from typing import Any, Generic, TypeVar

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sessionwarden.sqlalchemy.models import UserAuthMixin

UserModelT = TypeVar("UserModelT", bound=UserAuthMixin)


class SqlAlchemyUserStore(Generic[UserModelT]):
    def __init__(self, db_session: AsyncSession, *, user_model: type[UserModelT], key_name: str):
        self._db_session = db_session
        self._user_model = user_model
        self._key_name = key_name
        self._key_column = getattr(user_model, key_name)

    def key_of(self, user: UserModelT) -> Any:
        return getattr(user, self._key_name)

    async def get_by_key(self, key: Any) -> UserModelT | None:
        result = await self._db_session.execute(
            select(self._user_model).where(self._key_column == key)
        )

        return result.scalar_one_or_none()

    async def get_by_email(self, email: str) -> UserModelT | None:
        result = await self._db_session.execute(
            select(self._user_model).where(self._user_model.email == email)
        )

        return result.scalar_one_or_none()

    async def get_by_key_for_update(self, key: Any) -> UserModelT | None:
        # populate_existing overwrites a user already loaded in the session with the locked
        # row, so the caller sees what the row holds now rather than what it held before
        result = await self._db_session.execute(
            select(self._user_model)
            .where(self._key_column == key)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        return result.scalar_one_or_none()

    async def update(self, user: UserModelT) -> None:
        # Flushed here, so a database error comes from the store rather than from a commit
        # further on
        await self._db_session.flush()


class SqlAlchemyUnitOfWork:
    def __init__(self, db_session: AsyncSession):
        self._db_session = db_session

    async def commit(self) -> None:
        await self._db_session.commit()

    async def rollback(self) -> None:
        await self._db_session.rollback()
