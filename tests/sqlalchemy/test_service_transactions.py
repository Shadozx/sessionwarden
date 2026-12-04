import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, TypeVar
from uuid import UUID

import pytest
from argon2 import PasswordHasher, profiles
from pytest_mock import MockerFixture
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from structlog.testing import capture_logs
from structlog.typing import EventDict

from sessionwarden.config import AuthConfig
from sessionwarden.enums import SessionRevocationReason
from sessionwarden.errors import (
    AuthError,
    CurrentPasswordIncorrect,
    InvalidCredentials,
    InvalidToken,
    SessionNotFound,
)
from sessionwarden.passwords import (
    ARGON2_MIN_MEMORY_COST_KIB,
    ARGON2_MIN_PARALLELISM,
    ARGON2_MIN_TIME_COST,
    Argon2Hasher,
)
from sessionwarden.rules import (
    INITIAL_PASSWORD_VERSION,
    INITIAL_REFRESH_GENERATION,
    RefreshTokenMatch,
)
from sessionwarden.service import AuthService
from sessionwarden.sqlalchemy import build_auth_service
from sessionwarden.sqlalchemy.models import utc_now
from sessionwarden.sqlalchemy.stores import SqlAlchemySessionStore, SqlAlchemyUserStore
from sessionwarden.tokens import TokenCodec, TokenPair, parse_refresh_token
from tests.sqlalchemy.concurrency import (
    CONCURRENCY_TIMEOUT_SECONDS,
    FirstCallGate,
    count_checked_out_connections_while_held,
    hold_argon2,
    run_concurrently,
    run_second_behind_first,
)
from tests.sqlalchemy.models import IntKeyUser, IntKeyUserSession

T = TypeVar("T")

IntKeyAuthService = AuthService[IntKeyUser, IntKeyUserSession, Any]

CONFIG = AuthConfig(
    secret_key="test-secret-key-that-is-long-enough-for-races",
    refresh_hmac_key="test-refresh-hmac-key-that-is-long-enough-for-races",
    refresh_secret_key="test-refresh-secret-key-that-is-long-enough-for-races",
    email_fingerprint_key="test-email-fingerprint-key-that-is-long-enough-for-races",
    issuer="test-issuer",
    audience="test-audience",
    # The window must not be shorter than the longest wait of the second call, or a slow run
    # would take its replay for a reuse and revoke the session
    refresh_reuse_grace=timedelta(seconds=CONCURRENCY_TIMEOUT_SECONDS),
)
EMAIL = "user@example.com"
PASSWORD = "correct-horse-battery"
USERNAME = "user"
USER_AGENT = "race-test-agent"

NEW_PASSWORD = "new-" + PASSWORD
FIRST_NEW_PASSWORD = "first-" + PASSWORD
SECOND_NEW_PASSWORD = "second-" + PASSWORD
ONE_DAY = timedelta(days=1)
# Neither the current secret of a session nor its previous one, as in a reused token whose
# grace window is over: signed validly, so only the secret check turns it down
WRONG_SECRET = "wrong-refresh-secret"

GENERATION_AFTER_ONE_REFRESH = INITIAL_REFRESH_GENERATION + 1
PASSWORD_VERSION_AFTER_ONE_CHANGE = INITIAL_PASSWORD_VERSION + 1
REFRESH_SUCCESS_EVENT = "user_session_refresh_success"
LOGOUT_SUCCESS_EVENT = "user_logout_success"
REVOKED_SESSION_EVENT = "refresh_token_used_on_revoked_session"
LOGIN_REJECTED_PASSWORD_CHANGED_EVENT = "user_authenticate_rejected_password_changed"
PASSWORD_UPDATE_SUCCESS_EVENT = "password_update_success"
PASSWORD_UPDATE_REJECTED_PASSWORD_CHANGED_EVENT = "password_update_rejected_password_changed"

# Differs from the pinned parameters, so a hash made with it needs rehashing
OUTDATED_PASSWORD_PARAMETERS = profiles.CHEAPEST
EXPECTED_CHECKED_OUT_CONNECTIONS = 0
# A password change runs both, the check of the current password and the new hash
PASSWORD_CHANGE_ARGON2_OPERATIONS = [
    pytest.param("verify", id="verify"),
    pytest.param("hash", id="hash"),
]


class AuthCaller:
    """Calls the auth service as a request would: in a database session of its own.

    An AuthError is returned rather than raised, so a call that is meant to fail does not
    cancel the call it races against.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        password_hasher: Argon2Hasher,
    ):
        self._session_factory = session_factory
        self._password_hasher = password_hasher

    async def __call__(
        self, operation: Callable[[IntKeyAuthService], Awaitable[T]]
    ) -> T | AuthError:
        async with self._session_factory() as db_session:
            try:
                return await operation(auth_in(db_session, self._password_hasher))
            except AuthError as error:
                return error


def auth_in(db_session: AsyncSession, password_hasher: Argon2Hasher) -> IntKeyAuthService:
    """The service in a database session the caller keeps, to look at it after a failed call."""

    return build_auth_service(
        db_session,
        user_model=IntKeyUser,
        session_model=IntKeyUserSession,
        config=CONFIG,
        password_hasher=password_hasher,
    )


def logged_matches(logs: list[EventDict], event: str) -> list[str]:
    return [log["match"] for log in logs if log["event"] == event]


# Plain values rather than a Row, whose type parameters differ between SQLAlchemy 2.0 and 2.1
@dataclass(frozen=True)
class StoredSession:
    refresh_generation: int
    revoked_at: datetime | None
    revoked_reason: SessionRevocationReason | None


@dataclass(frozen=True)
class StoredUser:
    hashed_password: str
    password_version: int


async def stored_session(
    session_factory: async_sessionmaker[AsyncSession], session_id: UUID
) -> StoredSession:
    # A session of its own, so the test reads what was committed, not an object in memory
    async with session_factory() as db_session:
        result = await db_session.execute(
            select(
                IntKeyUserSession.refresh_generation,
                IntKeyUserSession.revoked_at,
                IntKeyUserSession.revoked_reason,
            ).where(IntKeyUserSession.id == session_id)
        )
        refresh_generation, revoked_at, revoked_reason = result.one()

        return StoredSession(
            refresh_generation=refresh_generation,
            revoked_at=revoked_at,
            revoked_reason=revoked_reason,
        )


async def stored_user(
    session_factory: async_sessionmaker[AsyncSession], user_key: int
) -> StoredUser:
    # A session of its own, so the test reads what was committed, not an object in memory
    async with session_factory() as db_session:
        result = await db_session.execute(
            select(IntKeyUser.hashed_password, IntKeyUser.password_version).where(
                IntKeyUser.id == user_key
            )
        )
        hashed_password, password_version = result.one()

        return StoredUser(hashed_password=hashed_password, password_version=password_version)


async def store_outdated_password_hash(
    session_factory: async_sessionmaker[AsyncSession], user_key: int
) -> None:
    # Written past the store, so the held update sees only the calls under test
    outdated_hash = PasswordHasher.from_parameters(OUTDATED_PASSWORD_PARAMETERS).hash(PASSWORD)
    async with session_factory() as db_session:
        await db_session.execute(
            update(IntKeyUser)
            .where(IntKeyUser.id == user_key)
            .values(hashed_password=outdated_hash)
        )
        await db_session.commit()


async def log_in(auth_caller: AuthCaller, password: str) -> TokenPair | AuthError:
    return await auth_caller(lambda auth: auth.authenticate(EMAIL, password, user_agent=USER_AGENT))


async def change_password(
    auth_caller: AuthCaller, user_key: int, new_password: str
) -> None | AuthError:
    return await auth_caller(
        lambda auth: auth.change_password(
            user_key, current_password=PASSWORD, new_password=new_password
        )
    )


def logged_events(logs: list[EventDict]) -> list[str]:
    return [log["event"] for log in logs]


async def lock_without_waiting(
    session_factory: async_sessionmaker[AsyncSession],
    model: type[IntKeyUser] | type[IntKeyUserSession],
    row_id: object,
) -> None:
    # NOWAIT fails at once if the row is locked, so success proves it is free
    async with session_factory() as db_session:
        await db_session.execute(
            select(model.id).where(model.id == row_id).with_for_update(nowait=True)
        )


@pytest.fixture(scope="module")
def password_hasher() -> Iterator[Argon2Hasher]:
    hasher = Argon2Hasher(
        concurrency=2,
        max_queue=4,
        time_cost=ARGON2_MIN_TIME_COST,
        memory_cost_kib=ARGON2_MIN_MEMORY_COST_KIB,
        parallelism=ARGON2_MIN_PARALLELISM,
    )
    yield hasher
    hasher.shutdown()


@pytest.fixture
def auth_caller(
    session_factory: async_sessionmaker[AsyncSession], password_hasher: Argon2Hasher
) -> AuthCaller:
    return AuthCaller(session_factory, password_hasher)


@pytest.fixture
async def user_key(
    session_factory: async_sessionmaker[AsyncSession], password_hasher: Argon2Hasher
) -> int:
    user = IntKeyUser(
        email=EMAIL, username=USERNAME, hashed_password=await password_hasher.hash(PASSWORD)
    )
    async with session_factory() as db_session:
        db_session.add(user)
        await db_session.commit()

    return user.id


@pytest.fixture
async def login_tokens(user_key: int, auth_caller: AuthCaller) -> TokenPair:
    tokens = await auth_caller(
        lambda auth: auth.authenticate(EMAIL, PASSWORD, user_agent=USER_AGENT)
    )
    assert isinstance(tokens, TokenPair)
    return tokens


@pytest.fixture
def held_user_update(mocker: MockerFixture, user_key: int) -> FirstCallGate:
    # Set up after the user is stored. The call that locks the user first reaches update
    # first: a login only when it rehashes, a password change always.
    gate = FirstCallGate()
    mocker.patch.object(
        SqlAlchemyUserStore,
        "update",
        autospec=True,
        side_effect=gate.wrap(SqlAlchemyUserStore.update),
    )
    return gate


@pytest.fixture
def session_id(login_tokens: TokenPair) -> UUID:
    parsed_token = parse_refresh_token(login_tokens.refresh_token)
    assert parsed_token is not None
    return parsed_token.session_id


class TestRefreshConcurrency:
    # Set up after the login, so that only the calls under test reach the held update. The
    # call that locks the session first reaches update first, and stays there until the other
    # one is queued behind its lock.
    @pytest.fixture
    def held_update(self, mocker: MockerFixture, login_tokens: TokenPair) -> FirstCallGate:
        gate = FirstCallGate()
        mocker.patch.object(
            SqlAlchemySessionStore,
            "update",
            autospec=True,
            side_effect=gate.wrap(SqlAlchemySessionStore.update),
        )
        return gate

    async def test_refresh_concurrent_same_token_returns_same_successor(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        login_tokens: TokenPair,
        session_id: UUID,
        held_update: FirstCallGate,
    ):
        refresh_token = login_tokens.refresh_token

        with capture_logs() as logs:
            first_result, second_result = await run_second_behind_first(
                auth_caller(lambda auth: auth.refresh(refresh_token)),
                auth_caller(lambda auth: auth.refresh(refresh_token)),
                gate=held_update,
                session_factory=session_factory,
            )

        assert isinstance(first_result, TokenPair)
        assert isinstance(second_result, TokenPair)
        successor_token = first_result.refresh_token
        assert second_result.refresh_token == successor_token
        assert sorted(logged_matches(logs, REFRESH_SUCCESS_EVENT)) == [
            RefreshTokenMatch.CURRENT.value,
            RefreshTokenMatch.PREVIOUS_IN_GRACE.value,
        ]
        stored = await stored_session(session_factory, session_id)
        assert stored.refresh_generation == GENERATION_AFTER_ONE_REFRESH
        assert stored.revoked_at is None
        follow_up_result = await auth_caller(lambda auth: auth.refresh(successor_token))
        assert isinstance(follow_up_result, TokenPair)

    async def test_logout_old_token_after_concurrent_refresh_revokes_session(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        login_tokens: TokenPair,
        session_id: UUID,
        held_update: FirstCallGate,
    ):
        old_token = login_tokens.refresh_token

        with capture_logs() as logs:
            refresh_result, logout_result = await run_second_behind_first(
                auth_caller(lambda auth: auth.refresh(old_token)),
                auth_caller(lambda auth: auth.logout(old_token)),
                gate=held_update,
                session_factory=session_factory,
            )

        assert isinstance(refresh_result, TokenPair)
        assert logout_result is None
        stored = await stored_session(session_factory, session_id)
        assert stored.revoked_reason == SessionRevocationReason.LOGOUT
        new_refresh_result = await auth_caller(
            lambda auth: auth.refresh(refresh_result.refresh_token)
        )
        assert isinstance(new_refresh_result, InvalidToken)
        new_access_result = await auth_caller(
            lambda auth: auth.resolve_access_token(refresh_result.access_token)
        )
        assert isinstance(new_access_result, InvalidToken)
        assert logged_matches(logs, REFRESH_SUCCESS_EVENT) == [RefreshTokenMatch.CURRENT.value]
        assert logged_matches(logs, LOGOUT_SUCCESS_EVENT) == [
            RefreshTokenMatch.PREVIOUS_IN_GRACE.value
        ]

    async def test_refresh_after_concurrent_logout_raises_invalid_token(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        login_tokens: TokenPair,
        session_id: UUID,
        held_update: FirstCallGate,
    ):
        refresh_token = login_tokens.refresh_token

        with capture_logs() as logs:
            logout_result, refresh_result = await run_second_behind_first(
                auth_caller(lambda auth: auth.logout(refresh_token)),
                auth_caller(lambda auth: auth.refresh(refresh_token)),
                gate=held_update,
                session_factory=session_factory,
            )

        assert logout_result is None
        assert isinstance(refresh_result, InvalidToken)
        stored = await stored_session(session_factory, session_id)
        assert stored.revoked_reason == SessionRevocationReason.LOGOUT
        assert logged_matches(logs, LOGOUT_SUCCESS_EVENT) == [RefreshTokenMatch.CURRENT.value]
        revoked_session_events = [log for log in logs if log["event"] == REVOKED_SESSION_EVENT]
        assert len(revoked_session_events) == 1

    async def test_logout_after_concurrent_logout_releases_session_lock(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        password_hasher: Argon2Hasher,
        login_tokens: TokenPair,
        session_id: UUID,
        held_update: FirstCallGate,
    ):
        # Two tabs log out with one token: the second finds the session revoked only once it
        # holds the lock
        refresh_token = login_tokens.refresh_token

        async def log_out_and_lock_row() -> None:
            async with session_factory() as db_session:
                await auth_in(db_session, password_hasher).logout(refresh_token)

                # The session is still open, so only the end of the logout's own transaction
                # can have released the row
                await lock_without_waiting(session_factory, IntKeyUserSession, session_id)

        first_result, _ = await run_second_behind_first(
            auth_caller(lambda auth: auth.logout(refresh_token)),
            log_out_and_lock_row(),
            gate=held_update,
            session_factory=session_factory,
        )

        assert first_result is None
        stored = await stored_session(session_factory, session_id)
        assert stored.revoked_reason == SessionRevocationReason.LOGOUT


class TestAuthenticateConcurrency:
    async def test_authenticate_concurrent_rehash_returns_tokens_to_both(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        password_hasher: Argon2Hasher,
        user_key: int,
        held_user_update: FirstCallGate,
    ):
        await store_outdated_password_hash(session_factory, user_key)

        first_result, second_result = await run_second_behind_first(
            log_in(auth_caller, PASSWORD),
            log_in(auth_caller, PASSWORD),
            gate=held_user_update,
            session_factory=session_factory,
        )

        assert isinstance(first_result, TokenPair)
        assert isinstance(second_result, TokenPair)
        stored = await stored_user(session_factory, user_key)
        assert await password_hasher.verify(PASSWORD, stored.hashed_password)
        assert not password_hasher.needs_rehash(stored.hashed_password)
        assert stored.password_version == INITIAL_PASSWORD_VERSION

    async def test_authenticate_during_concurrent_password_change_raises_invalid_credentials(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        user_key: int,
        held_user_update: FirstCallGate,
    ):
        with capture_logs() as logs:
            change_result, login_result = await run_second_behind_first(
                change_password(auth_caller, user_key, NEW_PASSWORD),
                log_in(auth_caller, PASSWORD),
                gate=held_user_update,
                session_factory=session_factory,
            )

        assert change_result is None
        assert isinstance(login_result, InvalidCredentials)
        # The old password was right when the login checked it; only the version check after
        # the lock can turn it down
        assert logged_events(logs).count(LOGIN_REJECTED_PASSWORD_CHANGED_EVENT) == 1
        assert isinstance(await log_in(auth_caller, NEW_PASSWORD), TokenPair)
        assert isinstance(await log_in(auth_caller, PASSWORD), InvalidCredentials)

    async def test_authenticate_during_argon2_releases_connection(
        self,
        mocker: MockerFixture,
        auth_caller: AuthCaller,
        engine: AsyncEngine,
        user_key: int,
    ):
        gate = hold_argon2(mocker, "verify")

        login_result, checked_out_connections = await run_concurrently(
            log_in(auth_caller, PASSWORD),
            count_checked_out_connections_while_held(gate, engine),
        )

        assert isinstance(login_result, TokenPair)
        assert checked_out_connections == EXPECTED_CHECKED_OUT_CONNECTIONS


class TestChangePasswordConcurrency:
    async def test_change_password_during_concurrent_rehash_sets_new_password(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        user_key: int,
        held_user_update: FirstCallGate,
    ):
        await store_outdated_password_hash(session_factory, user_key)

        login_result, change_result = await run_second_behind_first(
            log_in(auth_caller, PASSWORD),
            change_password(auth_caller, user_key, NEW_PASSWORD),
            gate=held_user_update,
            session_factory=session_factory,
        )

        assert isinstance(login_result, TokenPair)
        assert change_result is None
        stored = await stored_user(session_factory, user_key)
        assert stored.password_version == PASSWORD_VERSION_AFTER_ONE_CHANGE
        assert isinstance(await log_in(auth_caller, NEW_PASSWORD), TokenPair)
        assert isinstance(await log_in(auth_caller, PASSWORD), InvalidCredentials)

    async def test_change_password_concurrent_second_raises_current_password_incorrect(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        user_key: int,
        held_user_update: FirstCallGate,
    ):
        with capture_logs() as logs:
            first_result, second_result = await run_second_behind_first(
                change_password(auth_caller, user_key, FIRST_NEW_PASSWORD),
                change_password(auth_caller, user_key, SECOND_NEW_PASSWORD),
                gate=held_user_update,
                session_factory=session_factory,
            )

        assert first_result is None
        assert isinstance(second_result, CurrentPasswordIncorrect)
        events = logged_events(logs)
        assert events.count(PASSWORD_UPDATE_SUCCESS_EVENT) == 1
        assert events.count(PASSWORD_UPDATE_REJECTED_PASSWORD_CHANGED_EVENT) == 1
        stored = await stored_user(session_factory, user_key)
        assert stored.password_version == PASSWORD_VERSION_AFTER_ONE_CHANGE
        assert isinstance(await log_in(auth_caller, FIRST_NEW_PASSWORD), TokenPair)
        assert isinstance(await log_in(auth_caller, SECOND_NEW_PASSWORD), InvalidCredentials)

    @pytest.mark.parametrize("operation", PASSWORD_CHANGE_ARGON2_OPERATIONS)
    async def test_change_password_during_argon2_leaves_user_unlocked(
        self,
        mocker: MockerFixture,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        user_key: int,
        operation: str,
    ):
        gate = hold_argon2(mocker, operation)

        async def lock_user_without_waiting() -> None:
            await asyncio.wait_for(gate.entered.wait(), timeout=CONCURRENCY_TIMEOUT_SECONDS)

            try:
                await lock_without_waiting(session_factory, IntKeyUser, user_key)
            finally:
                gate.release.set()

        change_result, _ = await run_concurrently(
            change_password(auth_caller, user_key, NEW_PASSWORD),
            lock_user_without_waiting(),
        )

        assert change_result is None

    @pytest.mark.parametrize("operation", PASSWORD_CHANGE_ARGON2_OPERATIONS)
    async def test_change_password_during_argon2_releases_connection(
        self,
        mocker: MockerFixture,
        auth_caller: AuthCaller,
        engine: AsyncEngine,
        user_key: int,
        operation: str,
    ):
        gate = hold_argon2(mocker, operation)

        change_result, checked_out_connections = await run_concurrently(
            change_password(auth_caller, user_key, NEW_PASSWORD),
            count_checked_out_connections_while_held(gate, engine),
        )

        assert change_result is None
        assert checked_out_connections == EXPECTED_CHECKED_OUT_CONNECTIONS


class TestChangePasswordRollback:
    async def test_change_password_failing_revocation_leaves_user_unlocked_and_unchanged(
        self,
        mocker: MockerFixture,
        session_factory: async_sessionmaker[AsyncSession],
        password_hasher: Argon2Hasher,
        user_key: int,
        session_id: UUID,
    ):
        stored_before = await stored_user(session_factory, user_key)
        revocation_error = RuntimeError("Session revocation failed")
        mocker.patch.object(
            SqlAlchemySessionStore, "revoke_active", autospec=True, side_effect=revocation_error
        )

        async with session_factory() as db_session:
            with pytest.raises(RuntimeError) as exc_info:
                await auth_in(db_session, password_hasher).change_password(
                    user_key, current_password=PASSWORD, new_password=NEW_PASSWORD
                )

            assert exc_info.value is revocation_error
            # The session is still open: the lock is gone already, not when the session closes
            await lock_without_waiting(session_factory, IntKeyUser, user_key)
            # An application that commits after the error finds nothing of the change left
            await db_session.commit()

        assert await stored_user(session_factory, user_key) == stored_before
        stored = await stored_session(session_factory, session_id)
        assert stored.revoked_at is None


class TestRefreshReuseRevocation:
    async def test_refresh_reused_token_keeps_revocation_after_rollback(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        password_hasher: Argon2Hasher,
        session_id: UUID,
    ):
        reused_token = TokenCodec(CONFIG).create_refresh_token(session_id, WRONG_SECRET)

        async with session_factory() as db_session:
            with pytest.raises(InvalidToken):
                await auth_in(db_session, password_hasher).refresh(reused_token)

            # The session is still open: the revocation committed before the error released
            # the lock
            await lock_without_waiting(session_factory, IntKeyUserSession, session_id)

        stored = await stored_session(session_factory, session_id)
        assert stored.revoked_reason == SessionRevocationReason.REUSE_DETECTED


@asynccontextmanager
async def row_locked(
    session_factory: async_sessionmaker[AsyncSession],
    model: type[IntKeyUser] | type[IntKeyUserSession],
    row_id: object,
) -> AsyncIterator[None]:
    """Hold the row lock in a transaction of its own until the block ends."""

    async with session_factory() as db_session:
        await db_session.execute(select(model.id).where(model.id == row_id).with_for_update())
        yield


async def revoke_stored_session(
    session_factory: async_sessionmaker[AsyncSession], session_id: UUID
) -> None:
    async with session_factory() as db_session:
        await db_session.execute(
            update(IntKeyUserSession)
            .where(IntKeyUserSession.id == session_id)
            .values(revoked_at=utc_now(), revoked_reason=SessionRevocationReason.LOGOUT)
        )
        await db_session.commit()


async def expire_stored_session(
    session_factory: async_sessionmaker[AsyncSession], session_id: UUID
) -> None:
    async with session_factory() as db_session:
        await db_session.execute(
            update(IntKeyUserSession)
            .where(IntKeyUserSession.id == session_id)
            .values(expires_at=utc_now() - ONE_DAY)
        )
        await db_session.commit()


# Calls with a refresh token, and what each returns when the token's session is finished:
# refresh turns it down, logout ignores it
REFRESH_TOKEN_CALLS = [
    pytest.param(lambda auth, token: auth.refresh(token), InvalidToken, id="refresh"),
    pytest.param(lambda auth, token: auth.logout(token), type(None), id="logout"),
]
FINISHED_SESSION_STATES = [
    pytest.param(revoke_stored_session, id="revoked"),
    pytest.param(expire_stored_session, id="expired"),
]


class TestFinishedSessionLock:
    """A finished or foreign session is turned down without waiting for its row lock.

    Otherwise a stream of requests with one token queues on that row, each holding a database
    connection, and the token stays such a weapon after its session is revoked.
    """

    @pytest.mark.parametrize("make_finished", FINISHED_SESSION_STATES)
    @pytest.mark.parametrize(("call", "expected_type"), REFRESH_TOKEN_CALLS)
    async def test_refresh_token_call_finished_session_returns_without_waiting_for_lock(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        login_tokens: TokenPair,
        session_id: UUID,
        make_finished: Callable[[async_sessionmaker[AsyncSession], UUID], Awaitable[None]],
        call: Callable[[IntKeyAuthService, str], Awaitable[object]],
        expected_type: type,
    ):
        await make_finished(session_factory, session_id)

        async with row_locked(session_factory, IntKeyUserSession, session_id):
            result = await asyncio.wait_for(
                auth_caller(lambda auth: call(auth, login_tokens.refresh_token)),
                timeout=CONCURRENCY_TIMEOUT_SECONDS,
            )

        assert isinstance(result, expected_type)

    async def test_revoke_session_other_users_session_returns_without_waiting_for_lock(
        self,
        auth_caller: AuthCaller,
        session_factory: async_sessionmaker[AsyncSession],
        user_key: int,
        session_id: UUID,
    ):
        # No user owns the session under this key
        other_user_key = user_key + 1

        async with row_locked(session_factory, IntKeyUserSession, session_id):
            result = await asyncio.wait_for(
                auth_caller(lambda auth: auth.revoke_session(other_user_key, session_id)),
                timeout=CONCURRENCY_TIMEOUT_SECONDS,
            )

        assert isinstance(result, SessionNotFound)
        stored = await stored_session(session_factory, session_id)
        assert stored.revoked_at is None
