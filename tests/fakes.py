"""In-memory stand-ins for the application's models and storage, for service unit tests.

The user key is named pk and the session's link to it owner_key, not id and user_id, so the
tests show the service relies on no particular names. The stores copy the semantics of the SQL
the library was extracted with: a session expiring exactly now is no longer active but not
yet deleted, active sessions are listed most recently used first, and the "for update" reads
return the stored object itself, as populate_existing does. Locks and real transactions are tested on
Postgres, not here.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sessionwarden.enums import SessionRevocationReason
from sessionwarden.errors import AuthServiceBusy
from sessionwarden.rules import INITIAL_PASSWORD_VERSION


@dataclass
class FakeUser:
    pk: int
    email: str
    hashed_password: str
    password_changed_at: datetime
    password_version: int = INITIAL_PASSWORD_VERSION


@dataclass
class FakeUserSession:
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


def is_active(user_session: FakeUserSession, now: datetime) -> bool:
    return user_session.revoked_at is None and user_session.expires_at > now


class FakeUserStore:
    def __init__(self, users: Iterable[FakeUser] = ()):
        self.users = {user.pk: user for user in users}
        self.locked_keys: list[int] = []
        self.email_lookups: list[str] = []
        self.updated: list[FakeUser] = []
        # Runs just before a locked read returns, as another request that changed or deleted
        # the user while this one waited for the lock
        self.on_lock: Callable[[int], None] | None = None

    def key_of(self, user: FakeUser) -> int:
        return user.pk

    async def get_by_key(self, key: int) -> FakeUser | None:
        return self.users.get(key)

    async def get_by_email(self, email: str) -> FakeUser | None:
        self.email_lookups.append(email)

        return next((user for user in self.users.values() if user.email == email), None)

    async def get_by_key_for_update(self, key: int) -> FakeUser | None:
        self.locked_keys.append(key)
        if self.on_lock is not None:
            self.on_lock(key)

        return self.users.get(key)

    async def update(self, user: FakeUser) -> None:
        self.updated.append(user)


class FakeSessionStore:
    def __init__(self, user_store: FakeUserStore):
        self.sessions: dict[UUID, FakeUserSession] = {}
        self.locked_ids: list[UUID] = []
        self.updated: list[FakeUserSession] = []
        # Runs just before a locked read returns, so a test can tell what happened before the lock
        self.on_lock: Callable[[UUID], None] | None = None
        self._user_store = user_store

    def user_key_of(self, user_session: FakeUserSession) -> int:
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
    ) -> FakeUserSession:
        user_session = FakeUserSession(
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

    async def update(self, user_session: FakeUserSession) -> None:
        self.updated.append(user_session)

    async def get_by_id(self, session_id: UUID) -> FakeUserSession | None:
        return self.sessions.get(session_id)

    async def get_by_id_for_update(self, session_id: UUID) -> FakeUserSession | None:
        self.locked_ids.append(session_id)
        if self.on_lock is not None:
            self.on_lock(session_id)

        return self.sessions.get(session_id)

    async def get_active_with_user(
        self, session_id: UUID, now: datetime
    ) -> tuple[FakeUserSession, FakeUser] | None:
        user_session = self.sessions.get(session_id)
        if user_session is None or not is_active(user_session, now):
            return None

        user = await self._user_store.get_by_key(user_session.owner_key)
        if user is None:
            return None

        return user_session, user

    async def get_active_by_user(
        self, user_key: int, now: datetime, *, limit: int, offset: int
    ) -> list[FakeUserSession]:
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

    def _active_of(self, user_key: int, now: datetime) -> Iterable[FakeUserSession]:
        return (
            user_session
            for user_session in self.sessions.values()
            if user_session.owner_key == user_key and is_active(user_session, now)
        )

    @staticmethod
    def _revoke(
        sessions: list[FakeUserSession], *, now: datetime, reason: SessionRevocationReason
    ) -> int:
        for user_session in sessions:
            user_session.revoked_at = now
            user_session.revoked_reason = reason

        return len(sessions)


class FakeUnitOfWork:
    def __init__(self) -> None:
        self.commits = 0
        self.rollbacks = 0
        # Runs at every commit, so a test can check what had been changed by then
        self.on_commit: Callable[[], None] | None = None
        # Runs at every rollback, so a test can make the rollback itself fail
        self.on_rollback: Callable[[], None] | None = None
        # Stands for changes the application left in its session
        self.pending_changes = False

    async def commit(self) -> None:
        self.commits += 1
        if self.on_commit is not None:
            self.on_commit()

    async def rollback(self) -> None:
        self.rollbacks += 1
        if self.on_rollback is not None:
            self.on_rollback()

    def has_pending_changes(self) -> bool:
        return self.pending_changes


class FakePasswordHasher:
    """A hasher without Argon2: it returns what a test sets and records how it was called.

    on_verify and on_hash run when the service reaches the hasher, so a test can check what had
    already happened by then, such as a commit or a lock.
    """

    def __init__(self) -> None:
        self.verify_result = True
        self.needs_rehash_result = False
        self.hash_result = "fake-rehashed-password"
        self.verify_error: AuthServiceBusy | None = None
        self.hash_error: AuthServiceBusy | None = None
        self.verify_calls: list[tuple[str, str]] = []
        self.verify_dummy_calls: list[str] = []
        self.hash_calls: list[str] = []
        self.needs_rehash_calls: list[str] = []
        self.on_verify: Callable[[], None] | None = None
        self.on_hash: Callable[[], None] | None = None

    async def hash(self, password: str) -> str:
        self.hash_calls.append(password)
        if self.on_hash is not None:
            self.on_hash()
        if self.hash_error is not None:
            raise self.hash_error

        return self.hash_result

    async def verify(self, plain_password: str, hashed_password: str) -> bool:
        self.verify_calls.append((plain_password, hashed_password))

        return self._verify_outcome(self.verify_result)

    async def verify_dummy(self, plain_password: str) -> None:
        self.verify_dummy_calls.append(plain_password)
        self._verify_outcome(False)

    def needs_rehash(self, hashed_password: str) -> bool:
        self.needs_rehash_calls.append(hashed_password)

        return self.needs_rehash_result

    def _verify_outcome(self, result: bool) -> bool:
        if self.on_verify is not None:
            self.on_verify()
        if self.verify_error is not None:
            raise self.verify_error

        return result


class FakeClock:
    def __init__(self, now: datetime):
        self.now = now
        self.reads = 0

    def utc_now(self) -> datetime:
        self.reads += 1

        return self.now


if TYPE_CHECKING:
    from sessionwarden.passwords import Argon2Hasher
    from sessionwarden.protocols import (
        PasswordFields,
        PasswordHasher,
        SessionFields,
        SessionStore,
        UnitOfWork,
        UserStore,
    )

    # Checked by mypy only: the fakes must satisfy the store protocols, and the fake models must
    # carry the fields the service reaches through password_fields and session_fields
    _user_store: UserStore[FakeUser, int] = FakeUserStore()
    _session_store: SessionStore[FakeUserSession, FakeUser, int] = FakeSessionStore(FakeUserStore())
    _unit_of_work: UnitOfWork = FakeUnitOfWork()
    _password_hasher: PasswordHasher = FakePasswordHasher()

    def _check_argon2_hasher(hasher: Argon2Hasher) -> PasswordHasher:
        return hasher

    def _check_fields(user: FakeUser, user_session: FakeUserSession) -> None:
        _password_fields: PasswordFields = user
        _session_fields: SessionFields = user_session
