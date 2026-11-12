"""In-memory stand-ins for the application's models and storage, for service unit tests.

The user key is named pk and the session's link to it owner_key, not id and user_id, so the
tests show the service relies on no particular names. The stores copy the semantics of the SQL
behind them in the source: a session expiring exactly now is no longer active but not yet
deleted, active sessions are listed most recently used first, and the "for update" reads return
the stored object itself, as populate_existing does. Locks and real transactions are tested on
Postgres, not here.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sessionwarden.enums import SessionRevocationReason

INITIAL_PASSWORD_VERSION = 0


@dataclass
class FakeUser:
    pk: int
    email: str
    hashed_password: str
    password_changed_at: datetime
    password_version: int = INITIAL_PASSWORD_VERSION


@dataclass
class FakeSession:
    id: UUID
    owner_key: int
    user_agent: str | None
    created_at: datetime
    refresh_token_hash: str
    refresh_generation: int
    last_used_at: datetime
    expires_at: datetime
    previous_refresh_token_hash: str | None = None
    rotated_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_reason: SessionRevocationReason | None = None


def is_active(user_session: FakeSession, now: datetime) -> bool:
    return user_session.revoked_at is None and user_session.expires_at > now


class FakeUserStore:
    def __init__(self, users: Iterable[FakeUser] = ()):
        self.users = {user.pk: user for user in users}
        self.locked_keys: list[int] = []
        self.updated: list[FakeUser] = []

    def key_of(self, user: FakeUser) -> int:
        return user.pk

    async def get_by_key(self, key: int) -> FakeUser | None:
        return self.users.get(key)

    async def get_by_email(self, email: str) -> FakeUser | None:
        return next((user for user in self.users.values() if user.email == email), None)

    async def get_by_key_for_update(self, key: int) -> FakeUser | None:
        self.locked_keys.append(key)

        return self.users.get(key)

    async def update(self, user: FakeUser) -> None:
        self.updated.append(user)


class FakeSessionStore:
    def __init__(self, users: FakeUserStore):
        self.sessions: dict[UUID, FakeSession] = {}
        self.locked_ids: list[UUID] = []
        self.updated: list[FakeSession] = []
        self._users = users

    def user_key_of(self, user_session: FakeSession) -> int:
        return user_session.owner_key

    async def create(
        self,
        *,
        session_id: UUID,
        user_key: int,
        user_agent: str | None,
        refresh_generation: int,
        refresh_token_hash: str,
        created_at: datetime,
        last_used_at: datetime,
        expires_at: datetime,
    ) -> FakeSession:
        user_session = FakeSession(
            id=session_id,
            owner_key=user_key,
            user_agent=user_agent,
            created_at=created_at,
            refresh_token_hash=refresh_token_hash,
            refresh_generation=refresh_generation,
            last_used_at=last_used_at,
            expires_at=expires_at,
        )
        self.sessions[session_id] = user_session

        return user_session

    async def update(self, user_session: FakeSession) -> None:
        self.updated.append(user_session)

    async def get_by_id_for_update(self, session_id: UUID) -> FakeSession | None:
        self.locked_ids.append(session_id)

        return self.sessions.get(session_id)

    async def get_active_with_user(
        self, session_id: UUID, now: datetime
    ) -> tuple[FakeSession, FakeUser] | None:
        user_session = self.sessions.get(session_id)
        if user_session is None or not is_active(user_session, now):
            return None

        user = await self._users.get_by_key(user_session.owner_key)
        if user is None:
            return None

        return user_session, user

    async def get_active_by_user(
        self, user_key: int, now: datetime, *, limit: int, offset: int
    ) -> list[FakeSession]:
        # Most recently used first, ties broken by id, as the SQL orders them
        active = sorted(
            self._active_of(user_key, now),
            key=lambda user_session: (user_session.last_used_at, user_session.id),
            reverse=True,
        )

        return active[offset : offset + limit]

    async def revoke_active(
        self, user_key: int, *, now: datetime, reason: SessionRevocationReason
    ) -> int:
        return self._revoke(list(self._active_of(user_key, now)), now=now, reason=reason)

    async def revoke_active_except(
        self,
        user_key: int,
        *,
        keep_session_id: UUID,
        now: datetime,
        reason: SessionRevocationReason,
    ) -> int:
        others = [
            user_session
            for user_session in self._active_of(user_key, now)
            if user_session.id != keep_session_id
        ]

        return self._revoke(others, now=now, reason=reason)

    async def delete_expired_sessions(self, user_key: int, now: datetime) -> None:
        # Strictly before now, as in the SQL: a session expiring exactly now stays
        self.sessions = {
            session_id: user_session
            for session_id, user_session in self.sessions.items()
            if not (user_session.owner_key == user_key and user_session.expires_at < now)
        }

    def _active_of(self, user_key: int, now: datetime) -> Iterable[FakeSession]:
        return (
            user_session
            for user_session in self.sessions.values()
            if user_session.owner_key == user_key and is_active(user_session, now)
        )

    @staticmethod
    def _revoke(
        sessions: list[FakeSession], *, now: datetime, reason: SessionRevocationReason
    ) -> int:
        for user_session in sessions:
            user_session.revoked_at = now
            user_session.revoked_reason = reason

        return len(sessions)


class FakeUnitOfWork:
    def __init__(self) -> None:
        self.commits = 0
        self.rollbacks = 0

    async def commit(self) -> None:
        self.commits += 1

    async def rollback(self) -> None:
        self.rollbacks += 1


if TYPE_CHECKING:
    from sessionwarden.protocols import (
        PasswordFields,
        SessionFields,
        SessionStore,
        UnitOfWork,
        UserStore,
    )

    # Checked by mypy only: the fakes must satisfy the store protocols, and the fake models must
    # carry the fields the service reaches through password_fields and session_fields
    _users: UserStore[FakeUser, int] = FakeUserStore()
    _sessions: SessionStore[FakeSession, FakeUser, int] = FakeSessionStore(FakeUserStore())
    _unit_of_work: UnitOfWork = FakeUnitOfWork()

    def _check_fields(user: FakeUser, user_session: FakeSession) -> None:
        _password_fields: PasswordFields = user
        _session_fields: SessionFields = user_session
