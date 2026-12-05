"""The contract between the service and the storage layer, internal to the library.

Applications do not implement anything here: sessionwarden.sqlalchemy does, for the
application's own models. The protocols exist because the core cannot import SQLAlchemy.

The service is generic in three types the application chooses: its user model, its session
model and the type of its user key. It never reads a key attribute by name: the stores give it
the key of a user and the key a session points to, since the application names and types its
key as it likes. The model types are left unbounded, so the service hands the application's own
models back; a TypeVar bound to a protocol makes mypy reject SQLAlchemy models that satisfy it
(seen with mypy 2.3 and SQLAlchemy 2.0). The service reaches the authentication fields through
password_fields and session_fields instead, and the SQLAlchemy layer checks at startup that the
models carry those fields.

Session ids are UUIDs whatever the user key is, since they are part of the refresh token format.
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Protocol, TypeVar, cast
from uuid import UUID

from sessionwarden.enums import SessionRevocationReason

UserT = TypeVar("UserT")
# The session store only returns users, never takes them
UserT_co = TypeVar("UserT_co", covariant=True)
SessionT = TypeVar("SessionT")
KeyT = TypeVar("KeyT")

# The session table stores at most this many characters of the client's User-Agent header
USER_AGENT_MAX_LENGTH = 512


class PasswordFields(Protocol):
    """The authentication fields of a user; the library writes all but the email."""

    @property
    def email(self) -> str: ...

    hashed_password: str
    password_version: int
    password_changed_at: datetime


class SessionFields(Protocol):
    """The fields of a session the library reads and writes, apart from its user key."""

    @property
    def id(self) -> UUID: ...

    @property
    def user_agent(self) -> str | None: ...

    @property
    def created_at(self) -> datetime: ...

    refresh_token_hash: str
    previous_refresh_token_hash: str | None
    rotated_at: datetime | None
    refresh_generation: int
    last_used_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    revoked_reason: SessionRevocationReason | None


def password_fields(user: object) -> PasswordFields:
    return cast(PasswordFields, user)


def session_fields(user_session: object) -> SessionFields:
    return cast(SessionFields, user_session)


class UserStore(Protocol[UserT, KeyT]):
    def key_of(self, user: UserT) -> KeyT: ...

    async def get_by_key(self, key: KeyT) -> UserT | None: ...

    async def get_by_email(self, email: str) -> UserT | None: ...

    async def get_by_key_for_update(self, key: KeyT) -> UserT | None:
        """Lock the user row and read it again, overwriting a user object already loaded."""
        ...

    async def update(self, user: UserT) -> None: ...


class SessionStore(Protocol[SessionT, UserT_co, KeyT]):
    def user_key_of(self, user_session: SessionT) -> KeyT: ...

    async def create(
        self,
        *,
        session_id: UUID,
        user_key: KeyT,
        user_agent: str | None,
        refresh_generation: int,
        refresh_token_hash: str,
        created_at: datetime,
        last_used_at: datetime,
        expires_at: datetime,
    ) -> SessionT: ...

    async def update(self, user_session: SessionT) -> None: ...

    async def get_by_id(self, session_id: UUID) -> SessionT | None:
        """Read the session without locking its row."""
        ...

    async def get_by_id_for_update(self, session_id: UUID) -> SessionT | None:
        """Lock the session row and read it again, overwriting a session object already loaded."""
        ...

    async def get_active_with_user(
        self, session_id: UUID, now: datetime
    ) -> tuple[SessionT, UserT_co] | None: ...

    async def get_active_by_user(
        self, user_key: KeyT, now: datetime, *, limit: int, offset: int
    ) -> Sequence[SessionT]:
        """Active sessions of a user, most recently used first."""
        ...

    async def revoke_active(
        self, user_key: KeyT, *, now: datetime, reason: SessionRevocationReason
    ) -> int:
        """Revoke every active session of a user and return how many were revoked."""
        ...

    async def revoke_active_except(
        self,
        user_key: KeyT,
        *,
        keep_session_id: UUID,
        now: datetime,
        reason: SessionRevocationReason,
    ) -> int:
        """Revoke every active session of a user but one and return how many were revoked."""
        ...

    async def delete_expired_sessions(self, user_key: KeyT, now: datetime) -> None: ...


class UnitOfWork(Protocol):
    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...

    def has_pending_changes(self) -> bool:
        """Whether the session holds changes of the application not yet sent to the database.

        The service commits, and rolls back when it fails, so it would take such changes along;
        it refuses to start a write while there are any. Changes already flushed are past this
        check.
        """
        ...


class PasswordHasher(Protocol):
    """What the service needs from a hasher; Argon2Hasher is the one the library provides."""

    async def hash(self, password: str) -> str: ...

    async def verify(self, plain_password: str, hashed_password: str) -> bool: ...

    async def verify_dummy(self, plain_password: str) -> None: ...

    def needs_rehash(self, hashed_password: str) -> bool: ...
