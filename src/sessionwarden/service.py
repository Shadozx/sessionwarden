"""The authentication service: sessions, and password login on top of them."""

from collections.abc import Callable
from datetime import datetime
from typing import Generic
from uuid import UUID, uuid4

import structlog

from sessionwarden.config import AuthConfig
from sessionwarden.emails import fingerprint_email, normalize_email
from sessionwarden.errors import AuthServiceBusy, EmailAlreadyRegistered, InvalidCredentials
from sessionwarden.protocols import (
    USER_AGENT_MAX_LENGTH,
    KeyT,
    PasswordHasher,
    SessionStore,
    SessionT,
    UnitOfWork,
    UserStore,
    UserT,
    password_fields,
    session_fields,
)
from sessionwarden.rules import INITIAL_REFRESH_GENERATION, calculate_new_session_expiry
from sessionwarden.tokens import TokenCodec, TokenPair, hash_refresh_secret

logger = structlog.get_logger()


class AuthService(Generic[UserT, SessionT, KeyT]):
    """Authentication for one request: the stores work in the request's database session.

    The clock is called anew each time, so pass a function that reads the current time, such as
    lambda: clock.utc_now(), rather than a value or a function captured once.
    """

    def __init__(
        self,
        *,
        config: AuthConfig,
        password_hasher: PasswordHasher,
        user_store: UserStore[UserT, KeyT],
        session_store: SessionStore[SessionT, UserT, KeyT],
        unit_of_work: UnitOfWork,
        clock: Callable[[], datetime],
    ):
        self._config = config
        self._password_hasher = password_hasher
        self._user_store = user_store
        self._session_store = session_store
        self._unit_of_work = unit_of_work
        self._clock = clock
        self._codec = TokenCodec(config)

    async def start_session(self, user: UserT, *, user_agent: str | None) -> TokenPair:
        """Start a session for a user whose identity is already verified, and commit it.

        Password login ends here, and so does any other way of signing in.
        """

        tokens, _ = await self._start_session(user, user_agent=user_agent)

        return tokens

    async def authenticate(self, email: str, password: str, *, user_agent: str | None) -> TokenPair:
        email = normalize_email(email)
        existing_user = await self._user_store.get_by_email(email)
        # Kept apart from existing_user: the locked re-read below overwrites that object in
        # place, hash and version alike.
        verified_hash = password_fields(existing_user).hashed_password if existing_user else None
        verified_password_version = (
            password_fields(existing_user).password_version if existing_user else None
        )

        # Release the read transaction's connection before waiting for Argon2.
        await self._unit_of_work.commit()

        if verified_hash is not None:
            is_password_valid = await self._password_hasher.verify(password, verified_hash)
        else:
            is_password_valid = await self._password_hasher.verify_dummy(password)

        if existing_user is None or not is_password_valid:
            log_fields = (
                {"user_id": self._user_store.key_of(existing_user)}
                if existing_user is not None
                else {
                    "email_fingerprint": fingerprint_email(
                        email, key=self._config.email_fingerprint_key
                    )
                }
            )
            logger.warning("user_authenticate_failed", **log_fields)

            raise InvalidCredentials

        user_key = self._user_store.key_of(existing_user)

        # Rehashing only upgrades the stored hash, so it runs outside the lock.
        # A full hash queue skips the upgrade without preventing login.
        rehashed_password: str | None = None
        if verified_hash is not None and self._password_hasher.needs_rehash(verified_hash):
            try:
                rehashed_password = await self._password_hasher.hash(password)
            except AuthServiceBusy as exc:
                logger.warning(
                    "password_rehash_skipped_queue_full",
                    user_id=user_key,
                    pending_count=exc.pending_count,
                )

        # The password is verified without a lock so the slow hash check does not hold the user
        # row. The re-read takes the lock to serialize login with password changes: if the
        # password version changed after verification, the password used here is no longer
        # valid.
        locked_user = await self._user_store.get_by_key_for_update(user_key)

        if locked_user is None:
            logger.warning("user_authenticate_rejected_user_deleted", user_id=user_key)

            raise InvalidCredentials

        if password_fields(locked_user).password_version != verified_password_version:
            logger.warning("user_authenticate_rejected_password_changed", user_id=user_key)

            raise InvalidCredentials

        if rehashed_password is not None:
            password_fields(locked_user).hashed_password = rehashed_password
            await self._user_store.update(locked_user)

        tokens, user_session = await self._start_session(locked_user, user_agent=user_agent)

        if rehashed_password is not None:
            logger.info("password_rehashed", user_id=user_key)

        logger.info(
            "user_authenticate_success",
            user_id=user_key,
            session_id=str(session_fields(user_session).id),
        )

        return tokens

    async def ensure_email_available(self, email: str) -> None:
        """Raise EmailAlreadyRegistered if the email belongs to a user; for registration."""

        if await self._user_store.get_by_email(normalize_email(email)) is not None:
            raise EmailAlreadyRegistered

    async def _start_session(
        self, user: UserT, *, user_agent: str | None
    ) -> tuple[TokenPair, SessionT]:
        now = self._clock()
        user_key = self._user_store.key_of(user)

        await self._session_store.delete_expired_sessions(user_key, now)

        session_id = uuid4()
        secret = self._codec.derive_refresh_secret(session_id, INITIAL_REFRESH_GENERATION)
        user_session = await self._session_store.create(
            session_id=session_id,
            user_key=user_key,
            user_agent=user_agent[:USER_AGENT_MAX_LENGTH] if user_agent is not None else None,
            refresh_generation=INITIAL_REFRESH_GENERATION,
            refresh_token_hash=hash_refresh_secret(secret),
            created_at=now,
            last_used_at=now,
            expires_at=calculate_new_session_expiry(now=now, config=self._config),
        )
        tokens = self._issue_tokens(user_key, session_id, secret, now)

        await self._unit_of_work.commit()

        return tokens, user_session

    def _issue_tokens(
        self, user_key: KeyT, session_id: UUID, secret: str, now: datetime
    ) -> TokenPair:
        return TokenPair(
            access_token=self._codec.create_access_token(
                user_id=str(user_key), session_id=session_id, now=now
            ),
            refresh_token=self._codec.create_refresh_token(session_id, secret),
            expires_in=int(self._config.access_token_ttl.total_seconds()),
        )
