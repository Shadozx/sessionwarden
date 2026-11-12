from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from structlog.testing import capture_logs

from sessionwarden.config import AuthConfig
from sessionwarden.emails import fingerprint_email
from sessionwarden.errors import AuthServiceBusy, EmailAlreadyRegistered, InvalidCredentials
from sessionwarden.protocols import USER_AGENT_MAX_LENGTH
from sessionwarden.rules import INITIAL_REFRESH_GENERATION
from sessionwarden.service import AuthService
from sessionwarden.tokens import TokenCodec, TokenPair, hash_refresh_secret, parse_refresh_token
from tests.fakes import (
    FakeClock,
    FakePasswordHasher,
    FakeSession,
    FakeSessionStore,
    FakeUnitOfWork,
    FakeUser,
    FakeUserStore,
)
from tests.jwt_helpers import read_jwt_claims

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
ONE_DAY = timedelta(days=1)
ONE_SECOND = timedelta(seconds=1)

USER_KEY = 42
EMAIL = "user@example.com"
PASSWORD = "correct-password"
WRONG_PASSWORD = "wrong-password"
STORED_HASH = "stored-password-hash"
REHASHED_PASSWORD = "rehashed-password"
CHANGED_HASH = "changed-password-hash"
USER_AGENT = "unit-test-agent"
PENDING_COUNT = 22

# Commits of a successful login: the read transaction before Argon2, then the new session
LOGIN_COMMIT_COUNT = 2
# Commits of a rejected login: only the read transaction before Argon2
REJECTED_LOGIN_COMMIT_COUNT = 1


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
) -> AuthService[FakeUser, FakeSession, int]:
    return AuthService(
        config=CONFIG,
        password_hasher=password_hasher,
        user_store=user_store,
        session_store=session_store,
        unit_of_work=unit_of_work,
        clock=lambda: clock.utc_now(),
    )


def only_session(session_store: FakeSessionStore) -> FakeSession:
    (user_session,) = session_store.sessions.values()

    return user_session


def assert_tokens_name_session(tokens: TokenPair, user_session: FakeSession) -> None:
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
        service: AuthService[FakeUser, FakeSession, int],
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
        assert unit_of_work.commits == 1

    async def test_start_session_long_user_agent_sets_truncated_value(
        self,
        service: AuthService[FakeUser, FakeSession, int],
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        truncated_user_agent = "a" * USER_AGENT_MAX_LENGTH

        await service.start_session(user, user_agent=f"{truncated_user_agent}b")

        assert only_session(session_store).user_agent == truncated_user_agent

    async def test_start_session_deletes_only_sessions_expired_before_now(
        self,
        service: AuthService[FakeUser, FakeSession, int],
        session_store: FakeSessionStore,
        user: FakeUser,
    ):
        expired = await self.add_session(session_store, expires_at=NOW - ONE_SECOND)
        expiring_now = await self.add_session(session_store, expires_at=NOW)

        await service.start_session(user, user_agent=None)

        assert expired.id not in session_store.sessions
        assert expiring_now.id in session_store.sessions

    @staticmethod
    async def add_session(session_store: FakeSessionStore, *, expires_at: datetime) -> FakeSession:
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
        service: AuthService[FakeUser, FakeSession, int],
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

    async def test_authenticate_mixed_case_email_finds_user(
        self,
        service: AuthService[FakeUser, FakeSession, int],
        session_store: FakeSessionStore,
    ):
        await service.authenticate(f"  {EMAIL.title()} ", PASSWORD, user_agent=None)

        assert only_session(session_store).owner_key == USER_KEY

    async def test_authenticate_commits_before_verifying_password(
        self,
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
        password_hasher: FakePasswordHasher,
        user_store: FakeUserStore,
    ):
        await service.authenticate(EMAIL, PASSWORD, user_agent=None)

        assert password_hasher.needs_rehash_calls == [STORED_HASH]
        assert password_hasher.hash_calls == []
        assert user_store.updated == []

    async def test_authenticate_full_queue_skips_rehash(
        self,
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        service: AuthService[FakeUser, FakeSession, int],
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
        self, service: AuthService[FakeUser, FakeSession, int]
    ):
        await service.ensure_email_available(f"other-{EMAIL}")

    @pytest.mark.parametrize(
        "email",
        [pytest.param(EMAIL, id="same_case"), pytest.param(EMAIL.upper(), id="other_case")],
    )
    async def test_ensure_email_available_taken_email_raises_email_already_registered(
        self, service: AuthService[FakeUser, FakeSession, int], email: str
    ):
        with pytest.raises(EmailAlreadyRegistered):
            await service.ensure_email_available(email)
