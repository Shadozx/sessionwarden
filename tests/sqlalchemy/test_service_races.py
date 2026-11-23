from collections.abc import Awaitable, Callable, Iterator
from datetime import timedelta
from typing import Any, TypeVar
from uuid import UUID

import pytest
from pytest_mock import MockerFixture
from sqlalchemy import Row, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs
from structlog.typing import EventDict

from sessionwarden.config import AuthConfig
from sessionwarden.enums import SessionRevocationReason
from sessionwarden.errors import InvalidToken
from sessionwarden.passwords import (
    ARGON2_MIN_MEMORY_COST_KIB,
    ARGON2_MIN_PARALLELISM,
    ARGON2_MIN_TIME_COST,
    Argon2Hasher,
)
from sessionwarden.rules import INITIAL_REFRESH_GENERATION, RefreshTokenMatch
from sessionwarden.service import AuthService
from sessionwarden.sqlalchemy import build_auth_service
from sessionwarden.sqlalchemy.stores import SqlAlchemySessionStore
from sessionwarden.tokens import TokenPair, parse_refresh_token
from tests.sqlalchemy.concurrency import (
    CONCURRENCY_TIMEOUT_SECONDS,
    FirstCallGate,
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

GENERATION_AFTER_ONE_REFRESH = INITIAL_REFRESH_GENERATION + 1
REFRESH_SUCCESS_EVENT = "user_session_refresh_success"
LOGOUT_SUCCESS_EVENT = "user_logout_success"
REVOKED_SESSION_EVENT = "refresh_token_used_on_revoked_session"


class AuthCaller:
    """Calls the auth service as a request would: in a database session of its own.

    An InvalidToken is returned rather than raised, so a call that is meant to fail does not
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
    ) -> T | InvalidToken:
        async with self._session_factory() as db_session:
            auth = build_auth_service(
                db_session,
                user_model=IntKeyUser,
                session_model=IntKeyUserSession,
                config=CONFIG,
                password_hasher=self._password_hasher,
            )
            try:
                return await operation(auth)
            except InvalidToken as error:
                return error


def logged_matches(logs: list[EventDict], event: str) -> list[str]:
    return [log["match"] for log in logs if log["event"] == event]


async def stored_session(
    session_factory: async_sessionmaker[AsyncSession], session_id: UUID
) -> Row[Any]:
    # A session of its own, so the test reads what was committed, not an object in memory
    async with session_factory() as db_session:
        result = await db_session.execute(
            select(
                IntKeyUserSession.refresh_generation,
                IntKeyUserSession.revoked_at,
                IntKeyUserSession.revoked_reason,
            ).where(IntKeyUserSession.id == session_id)
        )
        return result.one()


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
async def login_tokens(
    session_factory: async_sessionmaker[AsyncSession],
    password_hasher: Argon2Hasher,
    auth_caller: AuthCaller,
) -> TokenPair:
    async with session_factory() as db_session:
        db_session.add(
            IntKeyUser(
                email=EMAIL,
                username=USERNAME,
                hashed_password=await password_hasher.hash(PASSWORD),
            )
        )
        await db_session.commit()

    tokens = await auth_caller(
        lambda auth: auth.authenticate(EMAIL, PASSWORD, user_agent=USER_AGENT)
    )
    assert isinstance(tokens, TokenPair)
    return tokens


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
