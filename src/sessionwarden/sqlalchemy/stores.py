"""The storage behind AuthService, on the application's AsyncSession and its own models.

The stores implement the protocols of sessionwarden.protocols with the SQL the library was
extracted with. They take the attribute names of the user key and of the session's
link to it, so they rely on no particular names. The application never builds them itself:
build_auth_service does.

The models may carry relationships of the application's own, eager loaded with
lazy="joined" too. Every query that returns models calls unique(): a joined collection
yields a row per element, which SQLAlchemy refuses to return without it. The locking queries
lock only the store's own table: Postgres refuses FOR UPDATE on the nullable side of an outer
join, and an inner join would lock the joined rows as well.

The locks are FOR NO KEY UPDATE, the lock an UPDATE that keeps the key takes: the stores never
change a key. Two of them still wait for each other, so logins, refreshes and password
changes stay serialized, while a foreign key check, which takes FOR KEY SHARE on the
referenced row, does not wait: the application can insert rows that reference a locked user
or session.
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Any, Generic, TypeVar, cast
from uuid import UUID

from sqlalchemy import CursorResult, delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sessionwarden.enums import SessionRevocationReason
from sessionwarden.sqlalchemy.models import UserAuthMixin, UserSessionMixin

UserModelT = TypeVar("UserModelT", bound=UserAuthMixin)
SessionModelT = TypeVar("SessionModelT", bound=UserSessionMixin)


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

        return result.unique().scalar_one_or_none()

    async def get_by_email(self, email: str) -> UserModelT | None:
        result = await self._db_session.execute(
            select(self._user_model).where(self._user_model.email == email)
        )

        return result.unique().scalar_one_or_none()

    async def get_by_key_for_update(self, key: Any) -> UserModelT | None:
        # populate_existing overwrites a user already loaded in the session with the locked
        # row, so the caller sees what the row holds now rather than what it held before
        result = await self._db_session.execute(
            select(self._user_model)
            .where(self._key_column == key)
            .with_for_update(of=self._user_model, key_share=True)
            .execution_options(populate_existing=True)
        )

        return result.unique().scalar_one_or_none()

    async def update(self, user: UserModelT) -> None:
        # Flushed here, so a database error comes from the store rather than from a commit
        # further on
        await self._db_session.flush()


class SqlAlchemySessionStore(Generic[SessionModelT, UserModelT]):
    """Sessions of the application's session model, linked to its users by owner_name.

    A session is active while revoked_at IS NULL AND expires_at > now: one expiring exactly
    now is no longer active, the same boundary as rules.is_session_active. Expired sessions
    are deleted only strictly before now, so that one stays until the next login.
    """

    def __init__(
        self,
        db_session: AsyncSession,
        *,
        session_model: type[SessionModelT],
        owner_name: str,
        user_model: type[UserModelT],
        user_key_name: str,
    ):
        self._db_session = db_session
        self._session_model = session_model
        self._owner_name = owner_name
        self._owner_column = getattr(session_model, owner_name)
        self._user_model = user_model
        self._user_key_column = getattr(user_model, user_key_name)

    def user_key_of(self, user_session: SessionModelT) -> Any:
        return getattr(user_session, self._owner_name)

    async def create(
        self,
        *,
        session_id: UUID,
        user_key: Any,
        user_agent: str | None,
        refresh_generation: int,
        refresh_token_hash: str,
        created_at: datetime,
        last_used_at: datetime,
        expires_at: datetime,
    ) -> SessionModelT:
        # Filled field by field: the constructor comes from the application's Base, and the
        # mixin is what types these fields. Every field is set, the empty ones too: a field left
        # unset stays unloaded after the insert, and a later bulk UPDATE skips it when it
        # updates the loaded objects, so the object would keep showing None.
        user_session = self._session_model()
        user_session.id = session_id
        user_session.user_agent = user_agent
        user_session.refresh_generation = refresh_generation
        user_session.refresh_token_hash = refresh_token_hash
        user_session.previous_refresh_token_hash = None
        user_session.rotated_at = None
        user_session.created_at = created_at
        user_session.last_used_at = last_used_at
        user_session.expires_at = expires_at
        user_session.revoked_at = None
        user_session.revoked_reason = None
        setattr(user_session, self._owner_name, user_key)
        self._db_session.add(user_session)
        await self._db_session.flush()

        return user_session

    async def update(self, user_session: SessionModelT) -> None:
        await self._db_session.flush()

    async def get_by_id(self, session_id: UUID) -> SessionModelT | None:
        result = await self._db_session.execute(
            select(self._session_model).where(self._session_model.id == session_id)
        )

        return result.unique().scalar_one_or_none()

    async def get_by_id_for_update(self, session_id: UUID) -> SessionModelT | None:
        # Locks last until the service commits or the request's cleanup rolls back
        result = await self._db_session.execute(
            select(self._session_model)
            .where(self._session_model.id == session_id)
            .with_for_update(of=self._session_model, key_share=True)
            .execution_options(populate_existing=True)
        )

        return result.unique().scalar_one_or_none()

    async def get_active_with_user(
        self, session_id: UUID, now: datetime
    ) -> tuple[SessionModelT, UserModelT] | None:
        result = await self._db_session.execute(
            select(self._session_model, self._user_model)
            .join(self._user_model, self._user_key_column == self._owner_column)
            .where(self._session_model.id == session_id)
            .where(self._session_model.revoked_at.is_(None))
            .where(self._session_model.expires_at > now)
        )
        # Unpacked as it is: SQLAlchemy 2.1 types a row's columns and deprecates tuples()
        row = result.unique().one_or_none()
        if row is None:
            return None

        user_session, user = row
        return user_session, user

    async def get_active_by_user(
        self, user_key: Any, now: datetime, *, limit: int, offset: int
    ) -> Sequence[SessionModelT]:
        result = await self._db_session.execute(
            select(self._session_model)
            .where(self._owner_column == user_key)
            .where(self._session_model.revoked_at.is_(None))
            .where(self._session_model.expires_at > now)
            # id breaks ties, so a page boundary between equal times stays where it was
            .order_by(self._session_model.last_used_at.desc(), self._session_model.id.desc())
            .limit(limit)
            .offset(offset)
        )

        return list(result.unique().scalars().all())

    async def revoke_active(
        self, user_key: Any, *, now: datetime, reason: SessionRevocationReason
    ) -> int:
        result = cast(
            CursorResult[Any],
            await self._db_session.execute(
                update(self._session_model)
                .where(self._owner_column == user_key)
                .where(self._session_model.revoked_at.is_(None))
                .where(self._session_model.expires_at > now)
                .values(revoked_at=now, revoked_reason=reason)
            ),
        )

        return result.rowcount

    async def revoke_active_except(
        self,
        user_key: Any,
        *,
        keep_session_id: UUID,
        now: datetime,
        reason: SessionRevocationReason,
    ) -> int:
        result = cast(
            CursorResult[Any],
            await self._db_session.execute(
                update(self._session_model)
                .where(self._owner_column == user_key)
                .where(self._session_model.revoked_at.is_(None))
                .where(self._session_model.expires_at > now)
                .where(self._session_model.id != keep_session_id)
                .values(revoked_at=now, revoked_reason=reason)
            ),
        )

        return result.rowcount

    async def delete_expired_sessions(self, user_key: Any, now: datetime) -> None:
        await self._db_session.execute(
            delete(self._session_model)
            .where(self._owner_column == user_key)
            .where(self._session_model.expires_at < now)
        )


class SqlAlchemyUnitOfWork:
    def __init__(self, db_session: AsyncSession):
        self._db_session = db_session

    async def commit(self) -> None:
        await self._db_session.commit()

    async def rollback(self) -> None:
        await self._db_session.rollback()

    def has_pending_changes(self) -> bool:
        db_session = self._db_session
        # dirty also holds an object whose attribute was set to the value it already had
        return bool(db_session.new or db_session.deleted) or any(
            db_session.is_modified(instance) for instance in db_session.dirty
        )
