import asyncio
import dataclasses
import re
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from structlog.testing import capture_logs

from sessionwarden.config import AuthConfig
from sessionwarden.emails import MAX_EMAIL_LENGTH, fingerprint_email
from sessionwarden.enums import SessionRevocationReason
from sessionwarden.errors import (
    AuthServiceBusy,
    CurrentPasswordIncorrect,
    EmailAlreadyRegistered,
    InvalidCredentials,
    InvalidToken,
    PasswordInvalidCharacters,
    PasswordTooLong,
    PasswordTooShort,
    SessionNotFound,
    UserNotFound,
)
from sessionwarden.passwords import MAX_PASSWORD_LENGTH
from sessionwarden.protocols import MAX_USER_AGENT_LENGTH
from sessionwarden.rules import INITIAL_REFRESH_GENERATION, MIN_REFRESHED_SESSION_LIFETIME
from sessionwarden.service import (
    MAX_SESSION_PAGE_LIMIT,
    MAX_SESSION_PAGE_OFFSET,
    AuthService,
    SessionPage,
)
from sessionwarden.tokens import TokenCodec, TokenPair, hash_refresh_secret, parse_refresh_token
from tests.fakes import (
    FakeClock,
    FakePasswordHasher,
    FakeSessionStore,
    FakeUnitOfWork,
    FakeUser,
    FakeUserSession,
    FakeUserStore,
)
from tests.jwt_helpers import encode_test_jwt, read_jwt_claims

ACCESS_TOKEN_TTL = timedelta(minutes=7)
SESSION_IDLE_TTL = timedelta(days=7)
CONFIG = AuthConfig(
    secret_key="test-secret-key-that-is-long-enough-for-service",
    refresh_hmac_key="test-refresh-hmac-key-that-is-long-enough-for-service",
    refresh_secret_key="test-refresh-secret-key-that-is-long-enough-for-service",
    email_fingerprint_key="test-email-fingerprint-key-that-is-long-enough-for-service",
    issuer="test-issuer",
    audience="test-audience",
    access_token_ttl=ACCESS_TOKEN_TTL,
    session_idle_ttl=SESSION_IDLE_TTL,
)
CODEC = TokenCodec(CONFIG)

NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
NAIVE_NOW = NOW.replace(tzinfo=None)
NAIVE_CLOCK_PATTERN = f"^{re.escape('clock must return a timezone-aware datetime.')}$"
PENDING_CHANGES_MESSAGE = (
    "The database session holds changes that are not committed: commit or roll them back "
    "before calling the service."
)
PENDING_CHANGES_PATTERN = f"^{re.escape(PENDING_CHANGES_MESSAGE)}$"
ONE_DAY = timedelta(days=1)
ONE_SECOND = timedelta(seconds=1)
# The time once a lock a call waited for is granted; the call must act at it, not at NOW
NOW_AFTER_LOCK = NOW + ONE_SECOND

USER_KEY = 42
EMAIL = "user@example.com"
PASSWORD = "correct-password"
WRONG_PASSWORD = "wrong-password"
STORED_HASH = "stored-password-hash"
REHASHED_PASSWORD = "rehashed-password"
CHANGED_HASH = "changed-password-hash"
USER_AGENT = "unit-test-agent"
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
USER_AGENT_DISCARDED_LOG = {
    "event": "user_session_user_agent_discarded",
    "user_id": USER_KEY,
    "log_level": "warning",
}
PENDING_COUNT = 22

# A lone surrogate has no UTF-8 form, so Argon2 cannot take this password at all
UNHASHABLE_PASSWORD = "correct\ud800password"
# Passwords a new one may not be, each within the length limits, yet Argon2 can take them:
# control characters, which no keyboard types into a password field, and characters that show
# nothing. A stored password may still hold one, set while the rule allowed it.
HASHABLE_INVALID_CHARACTER_PASSWORDS = [
    pytest.param("correct\x00password", id="nul"),
    pytest.param("correct\tpassword", id="tab"),
    pytest.param("correct\x1bpassword", id="escape"),
    pytest.param("correct\u200bpassword", id="zero_width_space"),
    pytest.param("correct\u3164password", id="hangul_filler"),
]
INVALID_CHARACTER_PASSWORDS = [
    *HASHABLE_INVALID_CHARACTER_PASSWORDS,
    pytest.param(UNHASHABLE_PASSWORD, id="lone_surrogate"),
]

LONE_SURROGATE_EMAIL = "us\ud800er@example.com"
# Addresses no user can have; with the first two the database could not even be queried
UNSUPPORTED_EMAILS = [
    pytest.param("us\x00er@example.com", id="nul"),
    pytest.param(LONE_SURROGATE_EMAIL, id="lone_surrogate"),
    # Shown the same as EMAIL, yet another string
    pytest.param("us​er@example.com", id="zero_width_space"),
    # The Kelvin sign, which lower-casing would turn into the ASCII "k" of kate@example.com
    pytest.param("Kate@example.com", id="kelvin_sign"),
    # The right shape, but longer than the column could hold
    pytest.param("u" * MAX_EMAIL_LENGTH + "@example.com", id="longer_than_column"),
]
UNSUPPORTED_EMAIL_LOG = {
    "event": "user_authenticate_rejected_unsupported_email",
    "log_level": "warning",
}

# Commits of a successful login: the read transaction before Argon2, then the new session
LOGIN_COMMIT_COUNT = 2
# Commits of a rejected login: only the read transaction before Argon2
REJECTED_LOGIN_COMMIT_COUNT = 1
# Commits of a logout that ignores its token: nothing is written, the transaction only ends
IGNORED_LOGOUT_COMMIT_COUNT = 1

# A current secret of the kind issued before secrets were derived from the generation
REFRESH_SECRET = "random-refresh-secret"
OTHER_RANDOM_SECRET = "other-random-refresh-secret"
WRONG_SECRET = "wrong-refresh-secret"
ONE_MICROSECOND = timedelta(microseconds=1)

MALFORMED_REFRESH_TOKEN = "malformed-token"
FORGED_SIGNATURE = "forged-signature"
MALFORMED_REFRESH_TOKENS = [
    pytest.param("", id="empty"),
    pytest.param(MALFORMED_REFRESH_TOKEN, id="malformed"),
    pytest.param("invalid-uuid.secret.signature", id="invalid_uuid"),
    # Outside the ASCII format: rejected as malformed before the signature is checked, so a
    # lone surrogate cannot fail to encode there
    pytest.param(f"{uuid4()}.secret.підроблений-підпис", id="non_ascii"),
    pytest.param(f"{uuid4()}.\ud800.signature", id="lone_surrogate"),
]
FORGED_SIGNATURES = [
    pytest.param(FORGED_SIGNATURE, id="ascii"),
    pytest.param("0" * 64, id="wrong_hex"),
]
WITHIN_GRACE_AGES = [
    pytest.param(ONE_SECOND, id="within_grace"),
    pytest.param(CONFIG.refresh_reuse_grace, id="at_grace_boundary"),
]


@pytest.fixture
def user() -> FakeUser:
    return FakeUser(
        pk=USER_KEY, email=EMAIL, hashed_password=STORED_HASH, password_changed_at=NOW - ONE_DAY
    )


@pytest.fixture
def user_store(user: FakeUser) -> FakeUserStore:
    return FakeUserStore([user])


@pytest.fixture
def session_store(user_store: FakeUserStore) -> FakeSessionStore:
    return FakeSessionStore(user_store)


@pytest.fixture
def unit_of_work() -> FakeUnitOfWork:
    return FakeUnitOfWork()


@pytest.fixture
def password_hasher() -> FakePasswordHasher:
    return FakePasswordHasher()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(NOW)


@pytest.fixture
def service(
    password_hasher: FakePasswordHasher,
    user_store: FakeUserStore,
    session_store: FakeSessionStore,
    unit_of_work: FakeUnitOfWork,
    clock: FakeClock,
) -> AuthService[FakeUser, FakeUserSession, int]:
    return AuthService(
        config=CONFIG,
        password_hasher=password_hasher,
        user_store=user_store,
        session_store=session_store,
        unit_of_work=unit_of_work,
        clock=lambda: clock.utc_now(),
    )


def advance_clock_at_lock(session_store: FakeSessionStore, clock: FakeClock) -> None:
    def advance(session_id: UUID) -> None:
        clock.now = NOW_AFTER_LOCK

    session_store.on_lock = advance


def only_session(session_store: FakeSessionStore) -> FakeUserSession:
    (user_session,) = session_store.sessions.values()

    return user_session


def assert_tokens_name_session(tokens: TokenPair, user_session: FakeUserSession) -> None:
    claims = read_jwt_claims(tokens.access_token)
    assert claims["sub"] == str(USER_KEY)
    assert claims["sid"] == str(user_session.id)
    assert claims["iat"] == NOW.timestamp()
    assert tokens.expires_in == int(ACCESS_TOKEN_TTL.total_seconds())

    parsed_token = parse_refresh_token(tokens.refresh_token)
    assert parsed_token is not None
    assert parsed_token.session_id == user_session.id
    assert parsed_token.secret == CODEC.derive_refresh_secret(
        user_session.id, INITIAL_REFRESH_GENERATION
    )
    assert CODEC.verify_refresh_token_signature(*parsed_token)
    assert user_session.refresh_token_hash == hash_refresh_secret(parsed_token.secret)


class TestStartSession:
    @pytest.mark.parametrize(
        "user_agent",
        [
            pytest.param(USER_AGENT, id="with_user_agent"),
            pytest.param(None, id="without_user_agent"),
        ],
    )
    async def test_start_session_creates_session_and_returns_tokens_for_it(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        user_agent: str | None,
    ):
        tokens = await service.start_session(user, user_agent=user_agent)

        user_session = only_session(session_store)
        assert user_session.owner_key == USER_KEY
        assert user_session.user_agent == user_agent
        assert user_session.created_at == user_session.last_used_at == NOW
        assert user_session.expires_at == NOW + SESSION_IDLE_TTL
        assert user_session.refresh_generation == INITIAL_REFRESH_GENERATION
        assert user_session.revoked_at is None
        assert_tokens_name_session(tokens, user_session)
        # A step of the application's transaction: the application commits it
        assert unit_of_work.commits == 0

    async def test_start_session_idle_lifetime_shorter_than_access_token_ends_token_with_session(
        self,
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        clock: FakeClock,
        user: FakeUser,
    ):
        short_idle_ttl = ACCESS_TOKEN_TTL - ONE_SECOND
        service = AuthService(
            config=dataclasses.replace(CONFIG, session_idle_ttl=short_idle_ttl),
            password_hasher=password_hasher,
            user_store=user_store,
            session_store=session_store,
            unit_of_work=unit_of_work,
            clock=lambda: clock.utc_now(),
        )

        tokens = await service.start_session(user, user_agent=None)

        assert read_jwt_claims(tokens.access_token)["exp"] == (NOW + short_idle_ttl).timestamp()
        assert tokens.expires_in == int(short_idle_ttl.total_seconds())

    async def test_start_session_long_user_agent_sets_truncated_value(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        truncated_user_agent = "a" * MAX_USER_AGENT_LENGTH

        await service.start_session(user, user_agent=f"{truncated_user_agent}b")

        assert only_session(session_store).user_agent == truncated_user_agent

    @pytest.mark.parametrize(
        "user_agent",
        [
            pytest.param(BROWSER_USER_AGENT, id="browser"),
            pytest.param("curl/8.11.1", id="curl"),
            pytest.param(" !~", id="printable_ascii_bounds"),
        ],
    )
    async def test_start_session_printable_ascii_user_agent_sets_it_unchanged(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        user: FakeUser,
        user_agent: str,
    ):
        with capture_logs() as logs:
            await service.start_session(user, user_agent=user_agent)

        assert only_session(session_store).user_agent == user_agent
        assert logs == []

    @pytest.mark.parametrize(
        "user_agent",
        [
            pytest.param("unit\x00agent", id="nul"),
            pytest.param("unit\tagent", id="tab"),
            pytest.param("unit\nagent", id="newline"),
            pytest.param("unit\x1b[31magent", id="escape_sequence"),
            pytest.param("unit\x7fagent", id="delete"),
            pytest.param("unit\x85agent", id="c1_control"),
            pytest.param("unit\ud800agent", id="lone_surrogate"),
            pytest.param("unit​agent", id="zero_width_space"),
            pytest.param("unit‮agent", id="right_to_left_override"),
            pytest.param("unit﻿agent", id="byte_order_mark"),
            pytest.param("unit agent", id="no_break_space"),
            pytest.param("unit-агент", id="cyrillic"),
            pytest.param("unit-é", id="latin_accent"),
            pytest.param("unit-\U0001f4f1", id="emoji"),
        ],
    )
    async def test_start_session_not_printable_ascii_user_agent_sets_none(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        user: FakeUser,
        user_agent: str,
    ):
        with capture_logs() as logs:
            await service.start_session(user, user_agent=user_agent)

        assert only_session(session_store).user_agent is None
        assert logs == [USER_AGENT_DISCARDED_LOG]

    async def test_start_session_long_user_agent_with_nul_past_cut_sets_truncated_value(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        # Cut before it is checked: what is past the column size is never stored, so it does
        # not matter what it holds
        longest_user_agent = "a" * MAX_USER_AGENT_LENGTH

        with capture_logs() as logs:
            await service.start_session(user, user_agent=f"{longest_user_agent}\x00")

        assert only_session(session_store).user_agent == longest_user_agent
        assert logs == []

    async def test_start_session_deletes_only_sessions_expired_before_now(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        expired = await self.add_session(session_store, expires_at=NOW - ONE_SECOND)
        expiring_now = await self.add_session(session_store, expires_at=NOW)

        await service.start_session(user, user_agent=None)

        assert expired.id not in session_store.sessions
        assert expiring_now.id in session_store.sessions

    async def test_start_session_naive_clock_raises_value_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        clock: FakeClock,
        user: FakeUser,
    ):
        clock.now = NAIVE_NOW

        with pytest.raises(ValueError, match=NAIVE_CLOCK_PATTERN):
            await service.start_session(user, user_agent=None)

        assert session_store.sessions == {}
        assert unit_of_work.commits == 0

    # The transaction is the application's: its pending changes are welcome, and a failure is
    # left for it to roll back
    async def test_start_session_pending_changes_adds_session_without_commit(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
    ):
        unit_of_work.pending_changes = True

        await service.start_session(user, user_agent=None)

        assert len(session_store.sessions) == 1
        assert unit_of_work.commits == 0

    async def test_start_session_failing_store_raises_same_error_without_rollback(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        monkeypatch: pytest.MonkeyPatch,
    ):
        error = RuntimeError("Session insert failed")

        async def fail_create(*args: object, **kwargs: object) -> FakeUserSession:
            raise error

        monkeypatch.setattr(session_store, "create", fail_create)

        with pytest.raises(RuntimeError) as exc_info:
            await service.start_session(user, user_agent=None)

        assert exc_info.value is error
        assert unit_of_work.commits == 0
        assert unit_of_work.rollbacks == 0

    @staticmethod
    async def add_session(
        session_store: FakeSessionStore, *, expires_at: datetime
    ) -> FakeUserSession:
        return await session_store.create(
            session_id=uuid4(),
            user_key=USER_KEY,
            user_agent=None,
            refresh_generation=INITIAL_REFRESH_GENERATION,
            refresh_token_hash=STORED_HASH,
            created_at=NOW - ONE_DAY,
            last_used_at=NOW - ONE_DAY,
            expires_at=expires_at,
        )


class TestAuthenticate:
    async def test_authenticate_valid_password_returns_tokens_for_new_session(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
    ):
        with capture_logs() as logs:
            tokens = await service.authenticate(EMAIL, PASSWORD, user_agent=USER_AGENT)

        user_session = only_session(session_store)
        assert_tokens_name_session(tokens, user_session)
        assert user_session.user_agent == USER_AGENT
        assert password_hasher.verify_calls == [(PASSWORD, STORED_HASH)]
        assert user_store.locked_keys == [USER_KEY]
        assert unit_of_work.commits == LOGIN_COMMIT_COUNT
        assert logs == [
            {
                "event": "user_authenticate_success",
                "user_id": USER_KEY,
                "session_id": str(user_session.id),
                "log_level": "info",
            }
        ]

    async def test_authenticate_password_of_max_length_verifies_password(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
    ):
        longest_password = "p" * MAX_PASSWORD_LENGTH

        await service.authenticate(EMAIL, longest_password, user_agent=None)

        assert password_hasher.verify_calls == [(longest_password, STORED_HASH)]

    @pytest.mark.parametrize(
        "password",
        [
            pytest.param("p" * (MAX_PASSWORD_LENGTH + 1), id="plain"),
            # Turned down for its length before it is encoded, so a huge string is never
            # copied into bytes
            pytest.param("p" * MAX_PASSWORD_LENGTH + "\ud800", id="unhashable"),
        ],
    )
    async def test_authenticate_password_longer_than_max_raises_invalid_credentials(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        password: str,
    ):
        with capture_logs() as logs:
            with pytest.raises(InvalidCredentials):
                await service.authenticate(EMAIL, password, user_agent=None)

        assert logs == [
            {
                "event": "user_authenticate_rejected_password_too_long",
                "email_fingerprint": fingerprint_email(EMAIL, key=CONFIG.email_fingerprint_key),
                "log_level": "warning",
            }
        ]
        assert password_hasher.verify_calls == []
        assert password_hasher.verify_dummy_calls == []
        assert session_store.sessions == {}
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize("email", UNSUPPORTED_EMAILS)
    async def test_authenticate_unsupported_email_raises_invalid_credentials(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        email: str,
    ):
        with capture_logs() as logs:
            with pytest.raises(InvalidCredentials):
                await service.authenticate(email, PASSWORD, user_agent=None)

        assert logs == [UNSUPPORTED_EMAIL_LOG]
        assert password_hasher.verify_calls == []
        assert password_hasher.verify_dummy_calls == []
        assert session_store.sessions == {}
        # A commit follows every lookup, so none means the database was not reached
        assert unit_of_work.commits == 0

    async def test_authenticate_unsupported_email_with_too_long_password_raises_invalid_credentials(
        self, service: AuthService[FakeUser, FakeUserSession, int]
    ):
        # The address cannot be encoded for the fingerprint the too-long event carries
        with capture_logs() as logs:
            with pytest.raises(InvalidCredentials):
                await service.authenticate(
                    LONE_SURROGATE_EMAIL, "p" * (MAX_PASSWORD_LENGTH + 1), user_agent=None
                )

        assert logs == [UNSUPPORTED_EMAIL_LOG]

    @pytest.mark.parametrize(
        "email",
        [pytest.param(EMAIL, id="known_email"), pytest.param(f"other-{EMAIL}", id="unknown_email")],
    )
    async def test_authenticate_unhashable_password_raises_invalid_credentials(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        unit_of_work: FakeUnitOfWork,
        email: str,
    ):
        with capture_logs() as logs:
            with pytest.raises(InvalidCredentials):
                await service.authenticate(email, UNHASHABLE_PASSWORD, user_agent=None)

        assert logs == [
            {
                "event": "user_authenticate_rejected_password_unencodable",
                "email_fingerprint": fingerprint_email(email, key=CONFIG.email_fingerprint_key),
                "log_level": "warning",
            }
        ]
        # Neither check is reached, not even the dummy one, which would fail on it
        assert password_hasher.verify_calls == []
        assert password_hasher.verify_dummy_calls == []
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize("password", HASHABLE_INVALID_CHARACTER_PASSWORDS)
    async def test_authenticate_stored_password_with_invalid_characters_returns_tokens(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        session_store: FakeSessionStore,
        password: str,
    ):
        # Not something a new password may hold, yet Argon2 decides: the rule may have been
        # narrowed since this password was set
        await service.authenticate(EMAIL, password, user_agent=None)

        assert password_hasher.verify_calls == [(password, STORED_HASH)]
        assert only_session(session_store).owner_key == USER_KEY

    async def test_authenticate_mixed_case_email_finds_user(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
    ):
        await service.authenticate(f"  {EMAIL.title()} ", PASSWORD, user_agent=None)

        assert only_session(session_store).owner_key == USER_KEY

    async def test_authenticate_commits_before_verifying_password(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        unit_of_work: FakeUnitOfWork,
    ):
        commits_at_verify: list[int] = []
        locks_at_verify: list[int] = []

        def record_state() -> None:
            commits_at_verify.append(unit_of_work.commits)
            locks_at_verify.extend(user_store.locked_keys)

        password_hasher.on_verify = record_state
        password_hasher.verify_result = False

        with pytest.raises(InvalidCredentials):
            await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert commits_at_verify == [REJECTED_LOGIN_COMMIT_COUNT]
        assert locks_at_verify == []

    async def test_authenticate_unknown_email_commits_before_dummy_verify(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        unit_of_work: FakeUnitOfWork,
    ):
        commits_at_verify: list[int] = []
        password_hasher.on_verify = lambda: commits_at_verify.append(unit_of_work.commits)

        with pytest.raises(InvalidCredentials):
            await service.authenticate(f"other-{EMAIL}", PASSWORD, user_agent=None)

        assert commits_at_verify == [REJECTED_LOGIN_COMMIT_COUNT]
        assert password_hasher.verify_dummy_calls == [PASSWORD]
        assert password_hasher.verify_calls == []

    @pytest.mark.parametrize(
        "email",
        [
            pytest.param(f"other-{EMAIL}", id="lowercase"),
            pytest.param(f"Other-{EMAIL.title()}", id="mixed_case"),
        ],
    )
    async def test_authenticate_unknown_email_raises_invalid_credentials(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        email: str,
    ):
        expected_fingerprint = fingerprint_email(f"other-{EMAIL}", key=CONFIG.email_fingerprint_key)

        with capture_logs() as logs:
            with pytest.raises(InvalidCredentials):
                await service.authenticate(email, PASSWORD, user_agent=None)

        assert logs == [
            {
                "event": "user_authenticate_failed",
                "email_fingerprint": expected_fingerprint,
                "log_level": "warning",
            }
        ]
        assert user_store.locked_keys == []
        assert session_store.sessions == {}
        assert unit_of_work.commits == REJECTED_LOGIN_COMMIT_COUNT

    async def test_authenticate_wrong_password_raises_invalid_credentials(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
    ):
        password_hasher.verify_result = False

        with capture_logs() as logs:
            with pytest.raises(InvalidCredentials):
                await service.authenticate(EMAIL, WRONG_PASSWORD, user_agent=None)

        assert logs == [
            {"event": "user_authenticate_failed", "user_id": USER_KEY, "log_level": "warning"}
        ]
        assert password_hasher.verify_calls == [(WRONG_PASSWORD, STORED_HASH)]
        assert user_store.locked_keys == []
        assert session_store.sessions == {}
        assert unit_of_work.commits == REJECTED_LOGIN_COMMIT_COUNT

    @pytest.mark.parametrize(
        "email",
        [pytest.param(EMAIL, id="known_email"), pytest.param(f"other-{EMAIL}", id="unknown_email")],
    )
    async def test_authenticate_full_hash_queue_raises_auth_service_busy(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        email: str,
    ):
        error = AuthServiceBusy(PENDING_COUNT)
        password_hasher.verify_error = error

        with pytest.raises(AuthServiceBusy) as exc_info:
            await service.authenticate(email, PASSWORD, user_agent=None)

        assert exc_info.value is error
        assert user_store.locked_keys == []
        assert session_store.sessions == {}
        assert unit_of_work.commits == REJECTED_LOGIN_COMMIT_COUNT

    async def test_authenticate_outdated_hash_updates_hashed_password(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        verified_password_version = user.password_version
        verified_password_changed_at = user.password_changed_at
        password_hasher.needs_rehash_result = True
        password_hasher.hash_result = REHASHED_PASSWORD

        with capture_logs() as logs:
            await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert password_hasher.needs_rehash_calls == [STORED_HASH]
        assert password_hasher.hash_calls == [PASSWORD]
        assert user_store.updated == [user]
        assert user.hashed_password == REHASHED_PASSWORD
        assert user.password_version == verified_password_version
        assert user.password_changed_at == verified_password_changed_at
        assert logs == [
            {"event": "password_rehashed", "user_id": USER_KEY, "log_level": "info"},
            {
                "event": "user_authenticate_success",
                "user_id": USER_KEY,
                "session_id": str(only_session(session_store).id),
                "log_level": "info",
            },
        ]

    async def test_authenticate_outdated_hash_rehashes_before_locking(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
    ):
        locks_at_hash: list[int] = []
        password_hasher.needs_rehash_result = True
        password_hasher.on_hash = lambda: locks_at_hash.extend(user_store.locked_keys)

        await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert locks_at_hash == []
        assert user_store.locked_keys == [USER_KEY]

    async def test_authenticate_fresh_hash_skips_rehash(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
    ):
        await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert password_hasher.needs_rehash_calls == [STORED_HASH]
        assert password_hasher.hash_calls == []
        assert user_store.updated == []

    async def test_authenticate_full_queue_skips_rehash(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        password_hasher.needs_rehash_result = True
        password_hasher.hash_error = AuthServiceBusy(PENDING_COUNT)

        with capture_logs() as logs:
            await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert password_hasher.hash_calls == [PASSWORD]
        assert user.hashed_password == STORED_HASH
        assert user_store.updated == []
        assert logs == [
            {
                "event": "password_rehash_skipped_queue_full",
                "user_id": USER_KEY,
                "pending_count": PENDING_COUNT,
                "log_level": "warning",
            },
            {
                "event": "user_authenticate_success",
                "user_id": USER_KEY,
                "session_id": str(only_session(session_store).id),
                "log_level": "info",
            },
        ]

    @pytest.mark.parametrize(
        "needs_rehash",
        [pytest.param(False, id="fresh_hash"), pytest.param(True, id="outdated_hash")],
    )
    async def test_authenticate_password_changed_after_verification_raises_invalid_credentials(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        needs_rehash: bool,
    ):
        verified_password_version = user.password_version
        password_hasher.needs_rehash_result = needs_rehash

        def change_password(key: int) -> None:
            # As populate_existing does: the locked re-read overwrites the same object
            user.hashed_password = CHANGED_HASH
            user.password_version = verified_password_version + 1

        user_store.on_lock = change_password

        with capture_logs() as logs:
            with pytest.raises(InvalidCredentials):
                await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert logs == [
            {
                "event": "user_authenticate_rejected_password_changed",
                "user_id": USER_KEY,
                "log_level": "warning",
            }
        ]
        assert user.hashed_password == CHANGED_HASH
        assert user_store.updated == []
        assert session_store.sessions == {}
        assert unit_of_work.commits == REJECTED_LOGIN_COMMIT_COUNT

    async def test_authenticate_hash_changed_without_password_change_returns_tokens(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        verified_password_version = user.password_version

        def rehash_elsewhere(key: int) -> None:
            # Another login rehashed the same password: the hash changes, the version does not
            user.hashed_password = REHASHED_PASSWORD

        user_store.on_lock = rehash_elsewhere

        tokens = await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert_tokens_name_session(tokens, only_session(session_store))
        assert password_hasher.verify_calls == [(PASSWORD, STORED_HASH)]
        assert user.hashed_password == REHASHED_PASSWORD
        assert user.password_version == verified_password_version

    async def test_authenticate_user_deleted_after_verification_raises_invalid_credentials(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
    ):
        def delete_user(key: int) -> None:
            del user_store.users[key]

        user_store.on_lock = delete_user

        with capture_logs() as logs:
            with pytest.raises(InvalidCredentials):
                await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert logs == [
            {
                "event": "user_authenticate_rejected_user_deleted",
                "user_id": USER_KEY,
                "log_level": "warning",
            }
        ]
        assert session_store.sessions == {}
        assert unit_of_work.commits == REJECTED_LOGIN_COMMIT_COUNT


class TestEnsureEmailAvailable:
    async def test_ensure_email_available_free_email_raises_nothing(
        self, service: AuthService[FakeUser, FakeUserSession, int], user_store: FakeUserStore
    ):
        await service.ensure_email_available(f"other-{EMAIL}")

        assert user_store.email_lookups == [f"other-{EMAIL}"]

    async def test_ensure_email_available_padded_mixed_case_email_looks_up_normalized_email(
        self, service: AuthService[FakeUser, FakeUserSession, int], user_store: FakeUserStore
    ):
        await service.ensure_email_available(f"  Other-{EMAIL.title()} ")

        assert user_store.email_lookups == [f"other-{EMAIL}"]

    @pytest.mark.parametrize("email", UNSUPPORTED_EMAILS)
    async def test_ensure_email_available_unsupported_email_raises_value_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        user_store: FakeUserStore,
        email: str,
    ):
        with pytest.raises(ValueError, match=r"^email is not a supported address\.$"):
            await service.ensure_email_available(email)

        assert user_store.email_lookups == []

    @pytest.mark.parametrize(
        "email",
        [pytest.param(EMAIL, id="same_case"), pytest.param(EMAIL.upper(), id="other_case")],
    )
    async def test_ensure_email_available_taken_email_raises_email_already_registered(
        self, service: AuthService[FakeUser, FakeUserSession, int], email: str
    ):
        with pytest.raises(EmailAlreadyRegistered):
            await service.ensure_email_available(email)


@pytest.fixture
async def active_session(session_store: FakeSessionStore) -> FakeUserSession:
    return await session_store.create(
        session_id=uuid4(),
        user_key=USER_KEY,
        user_agent=USER_AGENT,
        refresh_generation=INITIAL_REFRESH_GENERATION,
        refresh_token_hash=hash_refresh_secret(REFRESH_SECRET),
        created_at=NOW - ONE_DAY,
        last_used_at=NOW - ONE_DAY,
        expires_at=NOW + ONE_DAY,
    )


def refresh_token_for(user_session: FakeUserSession, secret: str = REFRESH_SECRET) -> str:
    return CODEC.create_refresh_token(user_session.id, secret)


def forged_token_for(user_session: FakeUserSession, signature: str) -> str:
    return f"{user_session.id}.{REFRESH_SECRET}.{signature}"


def without_revocation(user_session: FakeUserSession) -> FakeUserSession:
    return dataclasses.replace(user_session, revoked_at=None, revoked_reason=None)


def revoke(user_session: FakeUserSession) -> None:
    user_session.revoked_at = NOW - ONE_SECOND
    user_session.revoked_reason = SessionRevocationReason.LOGOUT


def expire(user_session: FakeUserSession) -> None:
    user_session.expires_at = NOW - ONE_SECOND


def keep_unrotated(user_session: FakeUserSession) -> None:
    pass


def set_unrelated_previous(user_session: FakeUserSession) -> None:
    user_session.previous_refresh_token_hash = hash_refresh_secret(OTHER_RANDOM_SECRET)
    user_session.rotated_at = NOW


def expire_rotation_grace(user_session: FakeUserSession) -> None:
    user_session.previous_refresh_token_hash = hash_refresh_secret(WRONG_SECRET)
    user_session.rotated_at = NOW - CONFIG.refresh_reuse_grace - ONE_MICROSECOND


def set_previous_without_rotated_at(user_session: FakeUserSession) -> None:
    user_session.previous_refresh_token_hash = hash_refresh_secret(WRONG_SECRET)


# Rotation states in which the wrong secret matches neither the current nor a usable previous one
REUSE_STATES = [
    pytest.param(keep_unrotated, id="never_rotated"),
    pytest.param(set_unrelated_previous, id="unrelated_previous"),
    pytest.param(expire_rotation_grace, id="grace_expired"),
    pytest.param(set_previous_without_rotated_at, id="missing_rotated_at"),
]


def rotate_away_from_presented(
    user_session: FakeUserSession, *, rotation_age: timedelta, current_secret: str
) -> None:
    """Make REFRESH_SECRET the previous secret and current_secret the current one."""

    user_session.refresh_token_hash = hash_refresh_secret(current_secret)
    user_session.previous_refresh_token_hash = hash_refresh_secret(REFRESH_SECRET)
    user_session.rotated_at = NOW - rotation_age


def present_previous_secret_in_grace(user_session: FakeUserSession) -> None:
    rotate_away_from_presented(
        user_session,
        rotation_age=ONE_SECOND,
        current_secret=CODEC.derive_refresh_secret(
            user_session.id, user_session.refresh_generation
        ),
    )


# Both secrets a refresh can be served with
SERVED_SECRETS = [
    pytest.param(keep_unrotated, id="current"),
    pytest.param(present_previous_secret_in_grace, id="previous_in_grace"),
]


def end_session_after(user_session: FakeUserSession, remaining: timedelta) -> None:
    """Make the session reach the end of its maximum lifetime remaining after NOW."""

    user_session.created_at = NOW - CONFIG.session_max_ttl + remaining
    user_session.expires_at = NOW + remaining


class TestRefresh:
    async def test_refresh_reads_clock_after_acquiring_session_lock(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        clock: FakeClock,
        active_session: FakeUserSession,
    ):
        advance_clock_at_lock(session_store, clock)

        await service.refresh(refresh_token_for(active_session))

        assert active_session.rotated_at == active_session.last_used_at == NOW_AFTER_LOCK
        assert session_store.locked_ids == [active_session.id]

    async def test_refresh_naive_clock_raises_value_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        clock: FakeClock,
        active_session: FakeUserSession,
    ):
        original_session = dataclasses.replace(active_session)
        clock.now = NAIVE_NOW

        with pytest.raises(ValueError, match=NAIVE_CLOCK_PATTERN):
            await service.refresh(refresh_token_for(active_session))

        assert active_session == original_session
        assert session_store.updated == []
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize(
        ("session_age", "expected_remaining_lifetime"),
        [
            pytest.param(ONE_DAY, SESSION_IDLE_TTL, id="idle_window"),
            pytest.param(CONFIG.session_max_ttl - ONE_DAY, ONE_DAY, id="absolute_limit"),
        ],
    )
    async def test_refresh_current_secret_rotates_secret_and_sets_expiration(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        session_age: timedelta,
        expected_remaining_lifetime: timedelta,
    ):
        active_session.created_at = NOW - session_age
        original_created_at = active_session.created_at
        original_hash = active_session.refresh_token_hash
        original_generation = active_session.refresh_generation

        tokens = await service.refresh(refresh_token_for(active_session))

        parsed_token = parse_refresh_token(tokens.refresh_token)
        assert parsed_token is not None
        assert parsed_token.session_id == active_session.id
        assert CODEC.verify_refresh_token_signature(*parsed_token)
        new_secret = CODEC.derive_refresh_secret(active_session.id, original_generation + 1)
        assert parsed_token.secret == new_secret
        assert active_session.refresh_token_hash == hash_refresh_secret(new_secret)
        assert active_session.previous_refresh_token_hash == original_hash
        assert active_session.refresh_generation == original_generation + 1
        assert active_session.rotated_at == active_session.last_used_at == NOW
        assert active_session.created_at == original_created_at
        assert active_session.expires_at == NOW + expected_remaining_lifetime
        claims = read_jwt_claims(tokens.access_token)
        assert claims["sub"] == str(USER_KEY)
        assert claims["sid"] == str(active_session.id)
        assert tokens.expires_in == int(ACCESS_TOKEN_TTL.total_seconds())
        assert session_store.updated == [active_session]
        assert unit_of_work.commits == 1

    # Sessions issued before secrets were derived hold a random one, and it must keep working
    async def test_refresh_random_current_secret_updates_to_derived_secret(
        self, service: AuthService[FakeUser, FakeUserSession, int], active_session: FakeUserSession
    ):
        original_generation = active_session.refresh_generation
        assert REFRESH_SECRET != CODEC.derive_refresh_secret(active_session.id, original_generation)

        tokens = await service.refresh(refresh_token_for(active_session))

        expected_secret = CODEC.derive_refresh_secret(active_session.id, original_generation + 1)
        parsed_token = parse_refresh_token(tokens.refresh_token)
        assert parsed_token is not None
        assert parsed_token.secret == expected_secret
        assert active_session.refresh_token_hash == hash_refresh_secret(expected_secret)

    @pytest.mark.parametrize("token", MALFORMED_REFRESH_TOKENS)
    async def test_refresh_malformed_token_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        token: str,
    ):
        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(token)

        assert logs == [{"event": "refresh_token_rejected_malformed", "log_level": "warning"}]
        assert session_store.locked_ids == []
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize("signature", FORGED_SIGNATURES)
    async def test_refresh_invalid_signature_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        signature: str,
    ):
        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(forged_token_for(active_session, signature))

        assert logs == [
            {
                "event": "refresh_token_rejected_invalid_signature",
                "session_id": str(active_session.id),
                "log_level": "warning",
            }
        ]
        assert active_session.revoked_at is None
        assert session_store.locked_ids == []
        assert unit_of_work.commits == 0

    async def test_refresh_unknown_session_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
    ):
        unknown_session_id = uuid4()
        token = CODEC.create_refresh_token(unknown_session_id, REFRESH_SECRET)

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(token)

        assert logs == [
            {
                "event": "refresh_token_rejected_session_not_found",
                "session_id": str(unknown_session_id),
                "log_level": "warning",
            }
        ]
        # A missing session is turned down before the lock
        assert session_store.locked_ids == []
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize(
        "revoked_reason",
        [pytest.param(reason, id=reason.value.lower()) for reason in SessionRevocationReason],
    )
    async def test_refresh_revoked_session_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        revoked_reason: SessionRevocationReason,
    ):
        revoked_at = NOW - ONE_SECOND
        active_session.revoked_at = revoked_at
        active_session.revoked_reason = revoked_reason

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(refresh_token_for(active_session))

        assert logs == [
            {
                "event": "refresh_token_used_on_revoked_session",
                "session_id": str(active_session.id),
                "revoked_reason": revoked_reason,
                "log_level": "warning",
            }
        ]
        assert active_session.revoked_at == revoked_at
        assert active_session.revoked_reason == revoked_reason
        assert session_store.updated == []
        assert unit_of_work.commits == 0
        # Turned down before the lock, so a stream of such calls cannot queue on the row
        assert session_store.locked_ids == []

    async def test_refresh_session_revoked_while_waiting_for_lock_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        active_session: FakeUserSession,
    ):
        session_store.on_lock = lambda session_id: revoke(active_session)

        with pytest.raises(InvalidToken):
            await service.refresh(refresh_token_for(active_session))

        assert session_store.updated == []

    async def test_refresh_session_deleted_while_waiting_for_lock_logs_not_found(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        active_session: FakeUserSession,
    ):
        # As a login's clean-up of expired sessions that won the lock
        def delete_session(session_id: UUID) -> None:
            del session_store.sessions[session_id]

        session_store.on_lock = delete_session

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(refresh_token_for(active_session))

        assert logs == [
            {
                "event": "refresh_token_rejected_session_not_found",
                "session_id": str(active_session.id),
                "log_level": "warning",
            }
        ]
        assert session_store.locked_ids == [active_session.id]
        assert session_store.updated == []

    @pytest.mark.parametrize(
        "elapsed_since_expiration",
        [pytest.param(ONE_DAY, id="expired"), pytest.param(timedelta(0), id="expiring_now")],
    )
    async def test_refresh_expired_session_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        elapsed_since_expiration: timedelta,
    ):
        active_session.expires_at = NOW - elapsed_since_expiration

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(refresh_token_for(active_session))

        assert logs == [
            {
                "event": "refresh_token_rejected_session_expired",
                "session_id": str(active_session.id),
                "log_level": "info",
            }
        ]
        assert active_session.revoked_at is None
        assert session_store.updated == []
        assert unit_of_work.commits == 0
        # Turned down before the lock, so a stream of such calls cannot queue on the row
        assert session_store.locked_ids == []

    @pytest.mark.parametrize("rotation_age", WITHIN_GRACE_AGES)
    async def test_refresh_previous_secret_in_grace_returns_current_successor(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        rotation_age: timedelta,
    ):
        current_secret = CODEC.derive_refresh_secret(
            active_session.id, active_session.refresh_generation
        )
        rotate_away_from_presented(
            active_session, rotation_age=rotation_age, current_secret=current_secret
        )
        unrotated = dataclasses.replace(active_session)

        with capture_logs() as logs:
            tokens = await service.refresh(refresh_token_for(active_session))

        parsed_token = parse_refresh_token(tokens.refresh_token)
        assert parsed_token is not None
        assert parsed_token.secret == current_secret
        assert CODEC.verify_refresh_token_signature(*parsed_token)
        assert active_session.refresh_token_hash == unrotated.refresh_token_hash
        assert active_session.previous_refresh_token_hash == unrotated.previous_refresh_token_hash
        assert active_session.refresh_generation == unrotated.refresh_generation
        assert active_session.rotated_at == unrotated.rotated_at
        assert active_session.revoked_at is None
        assert active_session.last_used_at == NOW
        assert active_session.expires_at == NOW + SESSION_IDLE_TTL
        assert read_jwt_claims(tokens.access_token)["sid"] == str(active_session.id)
        assert logs == [
            {
                "event": "user_session_refresh_success",
                "session_id": str(active_session.id),
                "match": "PREVIOUS_IN_GRACE",
                "log_level": "info",
            }
        ]
        assert session_store.updated == [active_session]
        assert unit_of_work.commits == 1

    # At the end of its maximum lifetime a session has too little left to issue tokens for
    @pytest.mark.parametrize("serve_secret", SERVED_SECRETS)
    async def test_refresh_session_ending_within_minimum_lifetime_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        serve_secret: Callable[[FakeUserSession], None],
    ):
        end_session_after(active_session, MIN_REFRESHED_SESSION_LIFETIME - ONE_MICROSECOND)
        serve_secret(active_session)
        untouched = dataclasses.replace(active_session)

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(refresh_token_for(active_session))

        assert logs == [
            {
                "event": "refresh_token_rejected_session_expired",
                "session_id": str(active_session.id),
                "log_level": "info",
            }
        ]
        assert active_session == untouched
        assert session_store.updated == []
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize(
        "remaining",
        [
            pytest.param(MIN_REFRESHED_SESSION_LIFETIME, id="minimum_lifetime"),
            pytest.param(ACCESS_TOKEN_TTL - ONE_SECOND, id="shorter_than_access_token"),
        ],
    )
    async def test_refresh_session_ending_before_access_token_ends_access_token_with_it(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        active_session: FakeUserSession,
        remaining: timedelta,
    ):
        end_session_after(active_session, remaining)

        tokens = await service.refresh(refresh_token_for(active_session))

        assert active_session.expires_at == NOW + remaining
        assert read_jwt_claims(tokens.access_token)["exp"] == (NOW + remaining).timestamp()
        assert tokens.expires_in == int(remaining.total_seconds())

    async def test_refresh_previous_secret_with_random_current_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
    ):
        rotate_away_from_presented(
            active_session, rotation_age=timedelta(0), current_secret=OTHER_RANDOM_SECRET
        )
        untouched = dataclasses.replace(active_session)

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(refresh_token_for(active_session))

        assert active_session == untouched
        assert logs == [
            {
                "event": "refresh_replay_unavailable",
                "session_id": str(active_session.id),
                "log_level": "warning",
            }
        ]
        assert session_store.updated == []
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize("make_rotation_state", REUSE_STATES)
    async def test_refresh_reused_secret_commits_revocation_before_raising(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        make_rotation_state: Callable[[FakeUserSession], None],
    ):
        make_rotation_state(active_session)
        unrevoked = dataclasses.replace(active_session)
        states_at_commit: list[tuple[list[FakeUserSession], object, object]] = []

        def record_state() -> None:
            states_at_commit.append(
                (
                    list(session_store.updated),
                    active_session.revoked_at,
                    active_session.revoked_reason,
                )
            )

        unit_of_work.on_commit = record_state

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.refresh(refresh_token_for(active_session, WRONG_SECRET))

        assert states_at_commit == [([active_session], NOW, SessionRevocationReason.REUSE_DETECTED)]
        assert logs == [
            {
                "event": "refresh_token_reuse_detected",
                "session_id": str(active_session.id),
                "user_id": USER_KEY,
                "log_level": "warning",
            }
        ]
        assert without_revocation(active_session) == unrevoked


class TestLogout:
    async def test_logout_current_secret_revokes_session(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        clock: FakeClock,
        active_session: FakeUserSession,
    ):
        advance_clock_at_lock(session_store, clock)

        with capture_logs() as logs:
            await service.logout(refresh_token_for(active_session))

        assert active_session.revoked_at == NOW_AFTER_LOCK
        assert active_session.revoked_reason == SessionRevocationReason.LOGOUT
        assert logs == [
            {
                "event": "user_logout_success",
                "session_id": str(active_session.id),
                "match": "CURRENT",
                "log_level": "info",
            }
        ]
        assert session_store.updated == [active_session]
        assert unit_of_work.commits == 1

    @pytest.mark.parametrize("token", MALFORMED_REFRESH_TOKENS)
    async def test_logout_malformed_token_skips_revocation(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        token: str,
    ):
        with capture_logs() as logs:
            await service.logout(token)

        assert logs == [{"event": "refresh_token_rejected_malformed", "log_level": "warning"}]
        assert session_store.locked_ids == []
        assert unit_of_work.commits == IGNORED_LOGOUT_COMMIT_COUNT

    @pytest.mark.parametrize("signature", FORGED_SIGNATURES)
    async def test_logout_invalid_signature_skips_revocation(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        signature: str,
    ):
        with capture_logs() as logs:
            await service.logout(forged_token_for(active_session, signature))

        assert logs == [
            {
                "event": "refresh_token_rejected_invalid_signature",
                "session_id": str(active_session.id),
                "log_level": "warning",
            }
        ]
        assert active_session.revoked_at is None
        assert session_store.locked_ids == []
        assert unit_of_work.commits == IGNORED_LOGOUT_COMMIT_COUNT

    async def test_logout_unknown_session_skips_revocation(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
    ):
        unknown_session_id = uuid4()

        with capture_logs() as logs:
            await service.logout(CODEC.create_refresh_token(unknown_session_id, WRONG_SECRET))

        assert logs == [
            {
                "event": "refresh_token_rejected_session_not_found",
                "session_id": str(unknown_session_id),
                "log_level": "warning",
            }
        ]
        assert session_store.updated == []
        assert unit_of_work.commits == IGNORED_LOGOUT_COMMIT_COUNT

    @pytest.mark.parametrize(
        "make_finished",
        [pytest.param(revoke, id="revoked"), pytest.param(expire, id="expired")],
    )
    async def test_logout_finished_session_skips_revocation(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        make_finished: Callable[[FakeUserSession], None],
    ):
        make_finished(active_session)
        finished = dataclasses.replace(active_session)

        await service.logout(refresh_token_for(active_session))

        assert active_session == finished
        assert session_store.locked_ids == []
        assert session_store.updated == []
        assert unit_of_work.commits == IGNORED_LOGOUT_COMMIT_COUNT

    async def test_logout_session_revoked_while_waiting_for_lock_ends_transaction(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
    ):
        # As a password change that won the lock: its revocation must stay as it was
        def revoke_for_password_change(session_id: UUID) -> None:
            active_session.revoked_at = NOW
            active_session.revoked_reason = SessionRevocationReason.PASSWORD_CHANGED

        session_store.on_lock = revoke_for_password_change

        await service.logout(refresh_token_for(active_session))

        assert active_session.revoked_reason == SessionRevocationReason.PASSWORD_CHANGED
        # The lock was taken, so the commit is what releases it
        assert session_store.locked_ids == [active_session.id]
        assert session_store.updated == []
        assert unit_of_work.commits == IGNORED_LOGOUT_COMMIT_COUNT

    async def test_logout_session_deleted_while_waiting_for_lock_logs_not_found(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
    ):
        # As a login's clean-up of expired sessions that won the lock
        def delete_session(session_id: UUID) -> None:
            del session_store.sessions[session_id]

        session_store.on_lock = delete_session

        with capture_logs() as logs:
            await service.logout(refresh_token_for(active_session))

        assert logs == [
            {
                "event": "refresh_token_rejected_session_not_found",
                "session_id": str(active_session.id),
                "log_level": "warning",
            }
        ]
        assert session_store.updated == []
        assert unit_of_work.commits == IGNORED_LOGOUT_COMMIT_COUNT

    @pytest.mark.parametrize(
        "make_rotation_state",
        [
            pytest.param(keep_unrotated, id="wrong_secret"),
            pytest.param(expire_rotation_grace, id="previous_secret_after_grace"),
        ],
    )
    async def test_logout_reused_secret_revokes_session_as_reuse(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        make_rotation_state: Callable[[FakeUserSession], None],
    ):
        make_rotation_state(active_session)
        unrevoked = dataclasses.replace(active_session)
        states_at_commit: list[tuple[object, object]] = []
        unit_of_work.on_commit = lambda: states_at_commit.append(
            (active_session.revoked_at, active_session.revoked_reason)
        )

        with capture_logs() as logs:
            await service.logout(refresh_token_for(active_session, WRONG_SECRET))

        assert states_at_commit == [(NOW, SessionRevocationReason.REUSE_DETECTED)]
        assert logs == [
            {
                "event": "logout_token_reuse_detected",
                "session_id": str(active_session.id),
                "user_id": USER_KEY,
                "log_level": "warning",
            }
        ]
        assert without_revocation(active_session) == unrevoked
        assert session_store.updated == [active_session]

    @pytest.mark.parametrize("rotation_age", WITHIN_GRACE_AGES)
    async def test_logout_previous_secret_in_grace_revokes_session(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        rotation_age: timedelta,
    ):
        rotate_away_from_presented(
            active_session, rotation_age=rotation_age, current_secret=OTHER_RANDOM_SECRET
        )
        unrevoked = dataclasses.replace(active_session)

        with capture_logs() as logs:
            await service.logout(refresh_token_for(active_session))

        assert without_revocation(active_session) == unrevoked
        assert active_session.revoked_at == NOW
        assert active_session.revoked_reason == SessionRevocationReason.LOGOUT
        assert logs == [
            {
                "event": "user_logout_success",
                "session_id": str(active_session.id),
                "match": "PREVIOUS_IN_GRACE",
                "log_level": "info",
            }
        ]
        assert unit_of_work.commits == 1


NEW_PASSWORD = "new-correct-password"
NEW_HASH = "new-password-hash"
OTHER_USER_KEY = USER_KEY + 1
# Commits of a successful password change: the read transaction before Argon2, then the change
PASSWORD_CHANGE_COMMIT_COUNT = 2
# Commits of a password change rejected after the read: only the read transaction
REJECTED_PASSWORD_CHANGE_COMMIT_COUNT = 1


async def add_active_session(
    session_store: FakeSessionStore, *, user_key: int, last_used_at: datetime = NOW - ONE_DAY
) -> FakeUserSession:
    return await session_store.create(
        session_id=uuid4(),
        user_key=user_key,
        user_agent=None,
        refresh_generation=INITIAL_REFRESH_GENERATION,
        refresh_token_hash=hash_refresh_secret(REFRESH_SECRET),
        created_at=NOW - ONE_DAY,
        last_used_at=last_used_at,
        expires_at=NOW + ONE_DAY,
    )


class TestChangePassword:
    @pytest.fixture(autouse=True)
    def new_hash(self, password_hasher: FakePasswordHasher) -> None:
        password_hasher.hash_result = NEW_HASH

    @pytest.mark.parametrize(
        "session_count",
        [pytest.param(0, id="no_sessions"), pytest.param(2, id="some_sessions")],
    )
    async def test_change_password_valid_passwords_sets_new_hash_and_revokes_sessions(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        session_count: int,
    ):
        sessions = [
            await add_active_session(session_store, user_key=USER_KEY) for _ in range(session_count)
        ]
        original_password_version = user.password_version
        states_at_commit: list[tuple[str, int, list[datetime | None]]] = []
        unit_of_work.on_commit = lambda: states_at_commit.append(
            (
                user.hashed_password,
                user.password_version,
                [user_session.revoked_at for user_session in sessions],
            )
        )

        with capture_logs() as logs:
            await service.change_password(
                USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
            )

        assert password_hasher.verify_calls == [(PASSWORD, STORED_HASH)]
        assert password_hasher.hash_calls == [NEW_PASSWORD]
        assert user.hashed_password == NEW_HASH
        assert user.password_version == original_password_version + 1
        assert user.password_changed_at == NOW
        assert user_store.updated == [user]
        assert user_store.locked_keys == [USER_KEY]
        assert unit_of_work.commits == PASSWORD_CHANGE_COMMIT_COUNT
        for user_session in sessions:
            assert user_session.revoked_at == NOW
            assert user_session.revoked_reason == SessionRevocationReason.PASSWORD_CHANGED
        # The first commit only ends the read transaction; the change lands in the second
        assert states_at_commit == [
            (STORED_HASH, original_password_version, [None] * session_count),
            (NEW_HASH, original_password_version + 1, [NOW] * session_count),
        ]
        assert logs == [
            {
                "event": "password_update_success",
                "user_id": USER_KEY,
                "revoked_count": session_count,
                "log_level": "info",
            }
        ]

    async def test_change_password_other_users_session_keeps_it_active(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
    ):
        other_session = await add_active_session(session_store, user_key=OTHER_USER_KEY)

        await service.change_password(
            USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
        )

        assert other_session.revoked_at is None
        assert other_session.revoked_reason is None

    async def test_change_password_commits_before_verifying_password(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        unit_of_work: FakeUnitOfWork,
    ):
        commits_at_verify: list[int] = []
        locks_at_verify: list[int] = []

        def record_state() -> None:
            commits_at_verify.append(unit_of_work.commits)
            locks_at_verify.extend(user_store.locked_keys)

        password_hasher.on_verify = record_state

        await service.change_password(
            USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
        )

        assert commits_at_verify == [REJECTED_PASSWORD_CHANGE_COMMIT_COUNT]
        assert locks_at_verify == []

    async def test_change_password_hashes_before_locking(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
    ):
        locks_at_hash: list[list[int]] = []
        password_hasher.on_hash = lambda: locks_at_hash.append(list(user_store.locked_keys))

        await service.change_password(
            USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
        )

        assert locks_at_hash == [[]]
        assert user_store.locked_keys == [USER_KEY]

    async def test_change_password_wrong_current_password_raises_current_password_incorrect(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
    ):
        user_session = await add_active_session(session_store, user_key=USER_KEY)
        password_hasher.verify_result = False

        with capture_logs() as logs:
            with pytest.raises(CurrentPasswordIncorrect):
                await service.change_password(
                    USER_KEY, current_password=WRONG_PASSWORD, new_password=NEW_PASSWORD
                )

        assert logs == [
            {"event": "password_update_failed", "user_id": USER_KEY, "log_level": "warning"}
        ]
        assert password_hasher.verify_calls == [(WRONG_PASSWORD, STORED_HASH)]
        assert password_hasher.hash_calls == []
        assert user.hashed_password == STORED_HASH
        assert user_store.locked_keys == []
        assert user_store.updated == []
        assert user_session.revoked_at is None
        assert unit_of_work.commits == REJECTED_PASSWORD_CHANGE_COMMIT_COUNT

    async def test_change_password_unknown_user_raises_user_not_found(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        unit_of_work: FakeUnitOfWork,
    ):
        with pytest.raises(UserNotFound):
            await service.change_password(
                OTHER_USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
            )

        assert password_hasher.verify_calls == []
        assert password_hasher.hash_calls == []
        assert user_store.locked_keys == []
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize(
        "operation",
        [pytest.param("verify", id="verify"), pytest.param("hash", id="hash")],
    )
    async def test_change_password_full_hash_queue_raises_auth_service_busy(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        operation: str,
    ):
        error = AuthServiceBusy(PENDING_COUNT)
        setattr(password_hasher, f"{operation}_error", error)

        with pytest.raises(AuthServiceBusy) as exc_info:
            await service.change_password(
                USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
            )

        assert exc_info.value is error
        assert user.hashed_password == STORED_HASH
        assert user_store.locked_keys == []
        assert user_store.updated == []
        assert unit_of_work.commits == REJECTED_PASSWORD_CHANGE_COMMIT_COUNT

    async def test_change_password_password_changed_after_verification_raises_current_password_incorrect(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
    ):
        user_session = await add_active_session(session_store, user_key=USER_KEY)
        changed_password_version = user.password_version + 1

        def change_password(key: int) -> None:
            # As populate_existing does: the locked re-read overwrites the same object
            user.hashed_password = CHANGED_HASH
            user.password_version = changed_password_version

        user_store.on_lock = change_password

        with capture_logs() as logs:
            with pytest.raises(CurrentPasswordIncorrect):
                await service.change_password(
                    USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
                )

        assert logs == [
            {
                "event": "password_update_rejected_password_changed",
                "user_id": USER_KEY,
                "log_level": "warning",
            }
        ]
        assert user.hashed_password == CHANGED_HASH
        assert user.password_version == changed_password_version
        assert user_store.updated == []
        assert user_session.revoked_at is None
        assert unit_of_work.commits == REJECTED_PASSWORD_CHANGE_COMMIT_COUNT

    async def test_change_password_user_deleted_after_verification_raises_user_not_found(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
    ):
        user_session = await add_active_session(session_store, user_key=USER_KEY)

        def delete_user(key: int) -> None:
            del user_store.users[key]

        user_store.on_lock = delete_user

        with pytest.raises(UserNotFound):
            await service.change_password(
                USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
            )

        assert user_store.updated == []
        assert user_session.revoked_at is None
        assert unit_of_work.commits == REJECTED_PASSWORD_CHANGE_COMMIT_COUNT

    async def test_change_password_revocation_failure_skips_commit(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        monkeypatch: pytest.MonkeyPatch,
    ):
        error = RuntimeError("Session revocation failed")

        async def fail_revocation(*args: object, **kwargs: object) -> int:
            raise error

        monkeypatch.setattr(session_store, "revoke_active", fail_revocation)

        with pytest.raises(RuntimeError) as exc_info:
            await service.change_password(
                USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
            )

        assert exc_info.value is error
        assert unit_of_work.commits == REJECTED_PASSWORD_CHANGE_COMMIT_COUNT

    @pytest.mark.parametrize(
        "new_password",
        [
            pytest.param("n" * CONFIG.min_password_length, id="min_length"),
            pytest.param("n" * MAX_PASSWORD_LENGTH, id="max_length"),
        ],
    )
    async def test_change_password_new_password_at_length_limit_sets_new_hash(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user: FakeUser,
        new_password: str,
    ):
        await service.change_password(
            USER_KEY, current_password=PASSWORD, new_password=new_password
        )

        assert password_hasher.hash_calls == [new_password]
        assert user.hashed_password == NEW_HASH

    @pytest.mark.parametrize(
        ("new_password", "error_class", "limit_name", "limit"),
        [
            pytest.param(
                "", PasswordTooShort, "min_length", CONFIG.min_password_length, id="empty"
            ),
            pytest.param(
                "n" * (CONFIG.min_password_length - 1),
                PasswordTooShort,
                "min_length",
                CONFIG.min_password_length,
                id="too_short",
            ),
            pytest.param(
                "n" * (MAX_PASSWORD_LENGTH + 1),
                PasswordTooLong,
                "max_length",
                MAX_PASSWORD_LENGTH,
                id="too_long",
            ),
        ],
    )
    async def test_change_password_new_password_out_of_limits_raises_length_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        new_password: str,
        error_class: type[Exception],
        limit_name: str,
        limit: int,
    ):
        with pytest.raises(error_class) as exc_info:
            await service.change_password(
                USER_KEY, current_password=PASSWORD, new_password=new_password
            )

        assert getattr(exc_info.value, limit_name) == limit
        assert password_hasher.verify_calls == []
        assert password_hasher.hash_calls == []
        assert user.hashed_password == STORED_HASH
        assert user_store.locked_keys == []
        assert unit_of_work.commits == 0

    async def test_change_password_current_password_longer_than_max_raises_current_password_incorrect(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        unit_of_work: FakeUnitOfWork,
    ):
        with capture_logs() as logs:
            with pytest.raises(CurrentPasswordIncorrect):
                await service.change_password(
                    USER_KEY,
                    current_password="p" * (MAX_PASSWORD_LENGTH + 1),
                    new_password=NEW_PASSWORD,
                )

        assert logs == [
            {"event": "password_update_failed", "user_id": USER_KEY, "log_level": "warning"}
        ]
        assert password_hasher.verify_calls == []
        assert unit_of_work.commits == 0

    async def test_change_password_unhashable_current_password_raises_current_password_incorrect(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        unit_of_work: FakeUnitOfWork,
    ):
        with capture_logs() as logs:
            with pytest.raises(CurrentPasswordIncorrect):
                await service.change_password(
                    USER_KEY, current_password=UNHASHABLE_PASSWORD, new_password=NEW_PASSWORD
                )

        assert logs == [
            {"event": "password_update_failed", "user_id": USER_KEY, "log_level": "warning"}
        ]
        assert password_hasher.verify_calls == []
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize("current_password", HASHABLE_INVALID_CHARACTER_PASSWORDS)
    async def test_change_password_stored_current_password_with_invalid_characters_sets_new_hash(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user: FakeUser,
        current_password: str,
    ):
        # Argon2 decides, as at login: the rule may have been narrowed since it was set
        await service.change_password(
            USER_KEY, current_password=current_password, new_password=NEW_PASSWORD
        )

        assert password_hasher.verify_calls == [(current_password, STORED_HASH)]
        assert user.hashed_password == NEW_HASH

    @pytest.mark.parametrize("new_password", INVALID_CHARACTER_PASSWORDS)
    async def test_change_password_new_password_with_invalid_characters_raises_password_invalid_characters(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        new_password: str,
    ):
        with pytest.raises(PasswordInvalidCharacters):
            await service.change_password(
                USER_KEY, current_password=PASSWORD, new_password=new_password
            )

        assert password_hasher.verify_calls == []
        assert password_hasher.hash_calls == []
        assert user.hashed_password == STORED_HASH
        assert user_store.locked_keys == []
        assert unit_of_work.commits == 0


def expire_now(user_session: FakeUserSession) -> None:
    user_session.expires_at = NOW


def keep_active(user_session: FakeUserSession) -> None:
    pass


SESSION_PAGE_LIMIT = 2
# The same as the Query(le=500) of the endpoints the service was extracted from, so their
# responses stay the same
EXPECTED_MAX_SESSION_PAGE_LIMIT = 500
# An application's schema bounds the offset with it, so a change shows in its responses
EXPECTED_MAX_SESSION_PAGE_OFFSET = 10_000


async def add_sessions_by_recency(
    session_store: FakeSessionStore, count: int
) -> list[FakeUserSession]:
    """Active sessions of the user, most recently used first."""

    return [
        await add_active_session(
            session_store, user_key=USER_KEY, last_used_at=NOW - (index + 1) * ONE_SECOND
        )
        for index in range(count)
    ]


UNAVAILABLE_STATES = [
    pytest.param(revoke, id="revoked"),
    pytest.param(expire, id="expired"),
    pytest.param(expire_now, id="expiring_now"),
]


class TestGetUserSessions:
    async def test_get_user_sessions_returns_active_own_sessions_most_recent_first(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
    ):
        older = await add_active_session(
            session_store, user_key=USER_KEY, last_used_at=NOW - ONE_DAY
        )
        newer = await add_active_session(
            session_store, user_key=USER_KEY, last_used_at=NOW - ONE_SECOND
        )
        for make_state in (revoke, expire, expire_now):
            make_state(await add_active_session(session_store, user_key=USER_KEY))
        await add_active_session(session_store, user_key=OTHER_USER_KEY)
        limit = SESSION_PAGE_LIMIT

        page = await service.get_user_sessions(USER_KEY, limit=limit, offset=0)

        assert page == SessionPage(items=[newer, older], limit=limit, offset=0, has_more=False)
        assert unit_of_work.commits == 0

    async def test_get_user_sessions_extra_row_returns_has_more(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
    ):
        sessions = await add_sessions_by_recency(session_store, SESSION_PAGE_LIMIT + 1)

        page = await service.get_user_sessions(USER_KEY, limit=SESSION_PAGE_LIMIT, offset=0)

        assert page.items == sessions[:SESSION_PAGE_LIMIT]
        assert page.has_more is True

    @pytest.mark.parametrize(
        ("offset", "expected_count"),
        [
            pytest.param(SESSION_PAGE_LIMIT, SESSION_PAGE_LIMIT, id="full"),
            pytest.param(SESSION_PAGE_LIMIT + 1, SESSION_PAGE_LIMIT - 1, id="short"),
            pytest.param(2 * SESSION_PAGE_LIMIT, 0, id="empty"),
        ],
    )
    async def test_get_user_sessions_last_page_returns_no_more(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        offset: int,
        expected_count: int,
    ):
        sessions = await add_sessions_by_recency(session_store, 2 * SESSION_PAGE_LIMIT)

        page = await service.get_user_sessions(USER_KEY, limit=SESSION_PAGE_LIMIT, offset=offset)

        assert page.items == sessions[offset : offset + expected_count]
        assert page.limit == SESSION_PAGE_LIMIT
        assert page.offset == offset
        assert page.has_more is False

    @pytest.mark.parametrize(
        ("limit", "offset", "message"),
        [
            pytest.param(0, 0, "limit must be at least 1.", id="zero_limit"),
            pytest.param(
                MAX_SESSION_PAGE_LIMIT + 1,
                0,
                f"limit must not exceed {MAX_SESSION_PAGE_LIMIT}.",
                id="limit_above_max",
            ),
            pytest.param(1, -1, "offset must not be negative.", id="negative_offset"),
            pytest.param(
                1,
                MAX_SESSION_PAGE_OFFSET + 1,
                f"offset must not exceed {MAX_SESSION_PAGE_OFFSET}.",
                id="offset_above_max",
            ),
        ],
    )
    async def test_get_user_sessions_invalid_page_raises_value_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        limit: int,
        offset: int,
        message: str,
    ):
        with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
            await service.get_user_sessions(USER_KEY, limit=limit, offset=offset)

    async def test_get_user_sessions_max_limit_returns_page(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
    ):
        sessions = await add_sessions_by_recency(session_store, SESSION_PAGE_LIMIT)

        page = await service.get_user_sessions(USER_KEY, limit=MAX_SESSION_PAGE_LIMIT, offset=0)

        assert page == SessionPage(
            items=sessions, limit=MAX_SESSION_PAGE_LIMIT, offset=0, has_more=False
        )

    def test_get_user_sessions_max_limit_equals_documented_value(self):
        assert MAX_SESSION_PAGE_LIMIT == EXPECTED_MAX_SESSION_PAGE_LIMIT

    async def test_get_user_sessions_max_offset_returns_page(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
    ):
        await add_sessions_by_recency(session_store, SESSION_PAGE_LIMIT)

        page = await service.get_user_sessions(
            USER_KEY, limit=SESSION_PAGE_LIMIT, offset=MAX_SESSION_PAGE_OFFSET
        )

        assert page == SessionPage(
            items=[], limit=SESSION_PAGE_LIMIT, offset=MAX_SESSION_PAGE_OFFSET, has_more=False
        )

    def test_get_user_sessions_max_offset_equals_documented_value(self):
        assert MAX_SESSION_PAGE_OFFSET == EXPECTED_MAX_SESSION_PAGE_OFFSET


class TestRevokeSession:
    async def test_revoke_session_own_active_session_revokes_it(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
    ):
        states_at_commit: list[tuple[datetime | None, SessionRevocationReason | None]] = []
        unit_of_work.on_commit = lambda: states_at_commit.append(
            (active_session.revoked_at, active_session.revoked_reason)
        )

        with capture_logs() as logs:
            await service.revoke_session(USER_KEY, active_session.id)

        assert states_at_commit == [(NOW, SessionRevocationReason.REVOKED_BY_USER)]
        assert session_store.locked_ids == [active_session.id]
        assert session_store.updated == [active_session]
        assert logs == [
            {
                "event": "user_session_revoked",
                "user_id": USER_KEY,
                "session_id": str(active_session.id),
                "log_level": "info",
            }
        ]

    async def test_revoke_session_reads_clock_after_acquiring_session_lock(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        clock: FakeClock,
        active_session: FakeUserSession,
    ):
        advance_clock_at_lock(session_store, clock)

        await service.revoke_session(USER_KEY, active_session.id)

        assert active_session.revoked_at == NOW_AFTER_LOCK

    async def test_revoke_session_unknown_id_raises_session_not_found(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
    ):
        unknown_id = uuid4()

        with capture_logs() as logs:
            with pytest.raises(SessionNotFound):
                await service.revoke_session(USER_KEY, unknown_id)

        # A missing session is turned down before the lock
        assert session_store.locked_ids == []
        assert session_store.updated == []
        assert unit_of_work.commits == 0
        assert logs == []

    @pytest.mark.parametrize("make_state", UNAVAILABLE_STATES)
    async def test_revoke_session_unavailable_own_session_raises_session_not_found(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        make_state: Callable[[FakeUserSession], None],
    ):
        make_state(active_session)
        original_session = dataclasses.replace(active_session)

        with capture_logs() as logs:
            with pytest.raises(SessionNotFound):
                await service.revoke_session(USER_KEY, active_session.id)

        assert active_session == original_session
        assert session_store.updated == []
        assert unit_of_work.commits == 0
        assert logs == []
        # Turned down before the lock, so a stream of such calls cannot queue on the row
        assert session_store.locked_ids == []

    async def test_revoke_session_revoked_while_waiting_for_lock_raises_session_not_found(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        active_session: FakeUserSession,
    ):
        session_store.on_lock = lambda session_id: revoke(active_session)

        with pytest.raises(SessionNotFound):
            await service.revoke_session(USER_KEY, active_session.id)

        assert session_store.updated == []

    @pytest.mark.parametrize(
        "make_state", [pytest.param(keep_active, id="active"), *UNAVAILABLE_STATES]
    )
    async def test_revoke_session_other_users_session_raises_session_not_found(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        make_state: Callable[[FakeUserSession], None],
    ):
        other_session = await add_active_session(session_store, user_key=OTHER_USER_KEY)
        make_state(other_session)
        original_session = dataclasses.replace(other_session)

        with capture_logs() as logs:
            with pytest.raises(SessionNotFound):
                await service.revoke_session(USER_KEY, other_session.id)

        assert other_session == original_session
        assert session_store.updated == []
        assert unit_of_work.commits == 0
        assert logs == [
            {
                "event": "user_session_permission_denied",
                "user_id": USER_KEY,
                "session_id": str(other_session.id),
                "log_level": "warning",
            }
        ]
        # Another user's session is turned down before the lock, so its owner's calls never
        # queue behind someone else's
        assert session_store.locked_ids == []


class TestRevokeOtherSessions:
    @pytest.mark.parametrize(
        "other_session_count",
        [pytest.param(0, id="none_revoked"), pytest.param(2, id="some_revoked")],
    )
    async def test_revoke_other_sessions_revokes_all_except_current(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
        other_session_count: int,
    ):
        other_sessions = [
            await add_active_session(session_store, user_key=USER_KEY)
            for _ in range(other_session_count)
        ]
        other_users_session = await add_active_session(session_store, user_key=OTHER_USER_KEY)
        revocations_at_commit: list[list[datetime | None]] = []
        unit_of_work.on_commit = lambda: revocations_at_commit.append(
            [user_session.revoked_at for user_session in other_sessions]
        )

        with capture_logs() as logs:
            revoked_count = await service.revoke_other_sessions(
                USER_KEY, current_session_id=active_session.id
            )

        assert revoked_count == other_session_count
        assert revocations_at_commit == [[NOW] * other_session_count]
        for user_session in other_sessions:
            assert user_session.revoked_reason == SessionRevocationReason.REVOKED_BY_USER
        assert active_session.revoked_at is None
        assert other_users_session.revoked_at is None
        assert logs == [
            {
                "event": "user_sessions_revoked",
                "user_id": USER_KEY,
                "revoked_count": other_session_count,
                "log_level": "info",
            }
        ]


class TestRevokeAllSessions:
    @pytest.mark.parametrize(
        "session_count",
        [pytest.param(0, id="none_revoked"), pytest.param(2, id="some_revoked")],
    )
    async def test_revoke_all_sessions_revokes_every_active_session(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        session_count: int,
    ):
        sessions = [
            await add_active_session(session_store, user_key=USER_KEY) for _ in range(session_count)
        ]
        revocations_at_commit: list[list[datetime | None]] = []
        unit_of_work.on_commit = lambda: revocations_at_commit.append(
            [user_session.revoked_at for user_session in sessions]
        )

        with capture_logs() as logs:
            revoked_count = await service.revoke_all_sessions(USER_KEY)

        assert revoked_count == session_count
        assert revocations_at_commit == [[NOW] * session_count]
        for user_session in sessions:
            assert user_session.revoked_reason == SessionRevocationReason.REVOKED_BY_USER
        assert logs == [
            {
                "event": "user_sessions_revoked_all",
                "user_id": USER_KEY,
                "revoked_count": session_count,
                "log_level": "info",
            }
        ]

    async def test_revoke_all_sessions_keeps_unavailable_and_other_users_sessions(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
    ):
        unavailable_sessions = []
        for make_state in (revoke, expire, expire_now):
            user_session = await add_active_session(session_store, user_key=USER_KEY)
            make_state(user_session)
            unavailable_sessions.append(user_session)
        other_users_session = await add_active_session(session_store, user_key=OTHER_USER_KEY)
        originals = [
            dataclasses.replace(user_session)
            for user_session in [*unavailable_sessions, other_users_session]
        ]

        revoked_count = await service.revoke_all_sessions(USER_KEY)

        assert revoked_count == 0
        assert [*unavailable_sessions, other_users_session] == originals


def access_token_for(user_session: FakeUserSession, *, user_id: str = str(USER_KEY)) -> str:
    return CODEC.create_access_token(user_id=user_id, session_id=user_session.id, now=NOW)


def access_token_with_session_claim(session_claim: object) -> str:
    claims = {
        **read_jwt_claims(
            CODEC.create_access_token(user_id=str(USER_KEY), session_id=uuid4(), now=NOW)
        ),
        "sid": session_claim,
    }

    return encode_test_jwt(claims, CONFIG.secret_key)


def inactive_log(session_id: UUID) -> dict[str, object]:
    return {
        "event": "token_rejected_session_inactive",
        "session_id": str(session_id),
        "log_level": "warning",
    }


class TestResolveAccessToken:
    async def test_resolve_access_token_active_session_returns_user_and_session(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        active_session: FakeUserSession,
    ):
        with capture_logs() as logs:
            resolved = await service.resolve_access_token(access_token_for(active_session))

        resolved_user, resolved_session = resolved
        assert resolved_user is user
        assert resolved_session is active_session
        assert unit_of_work.commits == 0
        assert logs == []

    async def test_resolve_access_token_token_from_started_session_returns_that_session(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        tokens = await service.start_session(user, user_agent=None)

        resolved = await service.resolve_access_token(tokens.access_token)

        assert resolved == (user, only_session(session_store))

    @pytest.mark.parametrize("make_state", UNAVAILABLE_STATES)
    async def test_resolve_access_token_unavailable_session_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        active_session: FakeUserSession,
        make_state: Callable[[FakeUserSession], None],
    ):
        make_state(active_session)

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.resolve_access_token(access_token_for(active_session))

        assert logs == [inactive_log(active_session.id)]

    async def test_resolve_access_token_unknown_session_raises_invalid_token(
        self, service: AuthService[FakeUser, FakeUserSession, int], active_session: FakeUserSession
    ):
        unknown_session = dataclasses.replace(active_session, id=uuid4())

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.resolve_access_token(access_token_for(unknown_session))

        assert logs == [inactive_log(unknown_session.id)]

    async def test_resolve_access_token_deleted_user_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        user_store: FakeUserStore,
        active_session: FakeUserSession,
    ):
        del user_store.users[USER_KEY]

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.resolve_access_token(access_token_for(active_session))

        assert logs == [inactive_log(active_session.id)]

    async def test_resolve_access_token_other_users_session_raises_invalid_token(
        self, service: AuthService[FakeUser, FakeUserSession, int], active_session: FakeUserSession
    ):
        token_user_id = str(OTHER_USER_KEY)

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.resolve_access_token(
                    access_token_for(active_session, user_id=token_user_id)
                )

        assert logs == [
            {
                "event": "token_rejected_session_user_mismatch",
                "session_id": str(active_session.id),
                "user_id": USER_KEY,
                "token_user_id": token_user_id,
                "log_level": "warning",
            }
        ]

    async def test_resolve_access_token_expired_token_raises_invalid_token(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        clock: FakeClock,
        active_session: FakeUserSession,
    ):
        token = access_token_for(active_session)
        clock.now = NOW + ACCESS_TOKEN_TTL

        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.resolve_access_token(token)

        assert logs == []

    @pytest.mark.parametrize(
        "session_claim",
        [pytest.param(42, id="number"), pytest.param("not-a-uuid", id="not_a_uuid")],
    )
    async def test_resolve_access_token_invalid_session_claim_raises_invalid_token(
        self, service: AuthService[FakeUser, FakeUserSession, int], session_claim: object
    ):
        with capture_logs() as logs:
            with pytest.raises(InvalidToken):
                await service.resolve_access_token(access_token_with_session_claim(session_claim))

        assert logs == [{"event": "token_rejected_malformed_session_id", "log_level": "warning"}]

    @pytest.mark.parametrize("token", MALFORMED_REFRESH_TOKENS)
    async def test_resolve_access_token_malformed_token_raises_invalid_token(
        self, service: AuthService[FakeUser, FakeUserSession, int], token: str
    ):
        with pytest.raises(InvalidToken):
            await service.resolve_access_token(token)

    async def test_resolve_access_token_refresh_token_raises_invalid_token(
        self, service: AuthService[FakeUser, FakeUserSession, int], active_session: FakeUserSession
    ):
        with pytest.raises(InvalidToken):
            await service.resolve_access_token(refresh_token_for(active_session))

    async def test_resolve_access_token_naive_clock_raises_value_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        clock: FakeClock,
        active_session: FakeUserSession,
    ):
        clock.now = NAIVE_NOW

        with pytest.raises(ValueError, match=NAIVE_CLOCK_PATTERN):
            await service.resolve_access_token(access_token_for(active_session))


class TestHashNewPassword:
    @pytest.mark.parametrize(
        "password",
        [
            pytest.param("n" * CONFIG.min_password_length, id="min_length"),
            pytest.param(NEW_PASSWORD, id="between_limits"),
            pytest.param("n" * MAX_PASSWORD_LENGTH, id="max_length"),
        ],
    )
    async def test_hash_new_password_within_limits_returns_hash(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        unit_of_work: FakeUnitOfWork,
        password: str,
    ):
        password_hasher.hash_result = NEW_HASH

        hashed_password = await service.hash_new_password(password)

        assert hashed_password == NEW_HASH
        assert password_hasher.hash_calls == [password]
        assert unit_of_work.commits == 0

    @pytest.mark.parametrize(
        ("password", "error_class", "limit_name", "limit"),
        [
            pytest.param(
                "", PasswordTooShort, "min_length", CONFIG.min_password_length, id="empty"
            ),
            pytest.param(
                "n" * (CONFIG.min_password_length - 1),
                PasswordTooShort,
                "min_length",
                CONFIG.min_password_length,
                id="too_short",
            ),
            pytest.param(
                "n" * (MAX_PASSWORD_LENGTH + 1),
                PasswordTooLong,
                "max_length",
                MAX_PASSWORD_LENGTH,
                id="too_long",
            ),
        ],
    )
    async def test_hash_new_password_out_of_limits_raises_length_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        password: str,
        error_class: type[Exception],
        limit_name: str,
        limit: int,
    ):
        with pytest.raises(error_class) as exc_info:
            await service.hash_new_password(password)

        assert getattr(exc_info.value, limit_name) == limit
        assert password_hasher.hash_calls == []

    @pytest.mark.parametrize("password", INVALID_CHARACTER_PASSWORDS)
    async def test_hash_new_password_with_invalid_characters_raises_password_invalid_characters(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
        password: str,
    ):
        with pytest.raises(PasswordInvalidCharacters):
            await service.hash_new_password(password)

        assert password_hasher.hash_calls == []

    async def test_hash_new_password_full_hash_queue_raises_auth_service_busy(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        password_hasher: FakePasswordHasher,
    ):
        error = AuthServiceBusy(PENDING_COUNT)
        password_hasher.hash_error = error

        with pytest.raises(AuthServiceBusy) as exc_info:
            await service.hash_new_password(NEW_PASSWORD)

        assert exc_info.value is error


WriteCall = Callable[
    [AuthService[FakeUser, FakeUserSession, int], FakeUser, FakeUserSession], Awaitable[object]
]

# Every method that commits, each called so that it reaches its commit. start_session is not
# among them: it leaves the commit to the application.
WRITE_METHOD_CALLS = [
    pytest.param(
        lambda service, user, user_session: service.authenticate(
            EMAIL, PASSWORD, user_agent=USER_AGENT
        ),
        id="authenticate",
    ),
    pytest.param(
        lambda service, user, user_session: service.refresh(refresh_token_for(user_session)),
        id="refresh",
    ),
    pytest.param(
        lambda service, user, user_session: service.logout(refresh_token_for(user_session)),
        id="logout",
    ),
    pytest.param(
        lambda service, user, user_session: service.change_password(
            USER_KEY, current_password=PASSWORD, new_password=NEW_PASSWORD
        ),
        id="change_password",
    ),
    pytest.param(
        lambda service, user, user_session: service.revoke_session(USER_KEY, user_session.id),
        id="revoke_session",
    ),
    pytest.param(
        lambda service, user, user_session: service.revoke_other_sessions(
            USER_KEY, current_session_id=user_session.id
        ),
        id="revoke_other_sessions",
    ),
    pytest.param(
        lambda service, user, user_session: service.revoke_all_sessions(USER_KEY),
        id="revoke_all_sessions",
    ),
]
# Calls a check that needs no database turns down, each with the error it raises
REJECTED_BEFORE_DATABASE_CALLS = [
    pytest.param(
        lambda service, user, user_session: service.authenticate(
            LONE_SURROGATE_EMAIL, PASSWORD, user_agent=USER_AGENT
        ),
        InvalidCredentials,
        id="authenticate_unsupported_email",
    ),
    pytest.param(
        lambda service, user, user_session: service.authenticate(
            EMAIL, "p" * (MAX_PASSWORD_LENGTH + 1), user_agent=USER_AGENT
        ),
        InvalidCredentials,
        id="authenticate_password_too_long",
    ),
    pytest.param(
        lambda service, user, user_session: service.authenticate(
            EMAIL, UNHASHABLE_PASSWORD, user_agent=USER_AGENT
        ),
        InvalidCredentials,
        id="authenticate_password_unhashable",
    ),
    pytest.param(
        lambda service, user, user_session: service.refresh(MALFORMED_REFRESH_TOKEN),
        InvalidToken,
        id="refresh_malformed_token",
    ),
    pytest.param(
        lambda service, user, user_session: service.refresh(
            forged_token_for(user_session, FORGED_SIGNATURE)
        ),
        InvalidToken,
        id="refresh_invalid_signature",
    ),
    pytest.param(
        lambda service, user, user_session: service.change_password(
            USER_KEY, current_password=PASSWORD, new_password=""
        ),
        PasswordTooShort,
        id="change_password_new_password_too_short",
    ),
    pytest.param(
        lambda service, user, user_session: service.change_password(
            USER_KEY, current_password=PASSWORD, new_password="n" * (MAX_PASSWORD_LENGTH + 1)
        ),
        PasswordTooLong,
        id="change_password_new_password_too_long",
    ),
    pytest.param(
        lambda service, user, user_session: service.change_password(
            USER_KEY, current_password=PASSWORD, new_password=UNHASHABLE_PASSWORD
        ),
        PasswordInvalidCharacters,
        id="change_password_new_password_invalid_characters",
    ),
    pytest.param(
        lambda service, user, user_session: service.change_password(
            USER_KEY, current_password="p" * (MAX_PASSWORD_LENGTH + 1), new_password=NEW_PASSWORD
        ),
        CurrentPasswordIncorrect,
        id="change_password_current_password_too_long",
    ),
    pytest.param(
        lambda service, user, user_session: service.change_password(
            USER_KEY, current_password=UNHASHABLE_PASSWORD, new_password=NEW_PASSWORD
        ),
        CurrentPasswordIncorrect,
        id="change_password_current_password_unhashable",
    ),
]
ROLLBACK_FAILED_LOG = {
    "event": "transaction_rollback_failed",
    "log_level": "error",
    "error_type": "RuntimeError",
}


def raise_error(error: BaseException) -> Callable[[], None]:
    def raise_it() -> None:
        raise error

    return raise_it


class TestRollbackOnError:
    @pytest.mark.parametrize("call", WRITE_METHOD_CALLS)
    async def test_write_method_failing_commit_rolls_back_and_raises_same_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        active_session: FakeUserSession,
        call: WriteCall,
    ):
        error = RuntimeError("commit failed")
        unit_of_work.on_commit = raise_error(error)

        with pytest.raises(RuntimeError) as exc_info:
            await call(service, user, active_session)

        assert exc_info.value is error
        assert unit_of_work.rollbacks == 1

    @pytest.mark.parametrize("call", WRITE_METHOD_CALLS)
    async def test_write_method_success_does_not_roll_back(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        active_session: FakeUserSession,
        call: WriteCall,
    ):
        await call(service, user, active_session)

        assert unit_of_work.rollbacks == 0

    # A rollback expires every object the application loaded in its session, so a call turned
    # down before it reaches the database must leave them as they are
    @pytest.mark.parametrize(("call", "error_class"), REJECTED_BEFORE_DATABASE_CALLS)
    async def test_write_method_rejected_before_database_does_not_roll_back(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        active_session: FakeUserSession,
        call: WriteCall,
        error_class: type[Exception],
    ):
        with pytest.raises(error_class):
            await call(service, user, active_session)

        assert unit_of_work.commits == 0
        assert unit_of_work.rollbacks == 0

    async def test_authenticate_wrong_password_rolls_back(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
        password_hasher: FakePasswordHasher,
    ):
        password_hasher.verify_result = False

        with pytest.raises(InvalidCredentials):
            await service.authenticate(EMAIL, WRONG_PASSWORD, user_agent=USER_AGENT)

        assert unit_of_work.rollbacks == 1

    async def test_refresh_reused_token_rolls_back_after_committing_revocation(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
        active_session: FakeUserSession,
    ):
        steps: list[str] = []
        unit_of_work.on_commit = lambda: steps.append("commit")
        unit_of_work.on_rollback = lambda: steps.append("rollback")

        with pytest.raises(InvalidToken):
            await service.refresh(refresh_token_for(active_session, WRONG_SECRET))

        # The revocation is committed first, so the rollback after it has nothing to undo
        assert steps == ["commit", "rollback"]
        assert active_session.revoked_reason == SessionRevocationReason.REUSE_DETECTED

    async def test_write_method_failing_rollback_logs_event_and_raises_original_error(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
    ):
        commit_error = RuntimeError("commit failed")
        unit_of_work.on_commit = raise_error(commit_error)
        unit_of_work.on_rollback = raise_error(RuntimeError("rollback failed"))

        with capture_logs() as logs, pytest.raises(RuntimeError) as exc_info:
            await service.revoke_all_sessions(USER_KEY)

        assert exc_info.value is commit_error
        assert [log for log in logs if log["event"] == ROLLBACK_FAILED_LOG["event"]] == [
            ROLLBACK_FAILED_LOG
        ]

    async def test_write_method_cancelled_does_not_roll_back(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        unit_of_work: FakeUnitOfWork,
    ):
        unit_of_work.on_commit = raise_error(asyncio.CancelledError())

        with pytest.raises(asyncio.CancelledError):
            await service.revoke_all_sessions(USER_KEY)

        assert unit_of_work.rollbacks == 0


class TestPendingChanges:
    # Committing would save the application's changes and a rollback would throw them away, so
    # the call is refused before it reaches the database and leaves them to the application
    @pytest.mark.parametrize("call", WRITE_METHOD_CALLS)
    async def test_write_method_pending_changes_raises_value_error_without_commit_or_rollback(
        self,
        service: AuthService[FakeUser, FakeUserSession, int],
        user_store: FakeUserStore,
        session_store: FakeSessionStore,
        unit_of_work: FakeUnitOfWork,
        user: FakeUser,
        active_session: FakeUserSession,
        call: WriteCall,
    ):
        unit_of_work.pending_changes = True

        with pytest.raises(ValueError, match=PENDING_CHANGES_PATTERN):
            await call(service, user, active_session)

        assert user_store.locked_keys == []
        assert session_store.locked_ids == []
        assert unit_of_work.commits == 0
        assert unit_of_work.rollbacks == 0
