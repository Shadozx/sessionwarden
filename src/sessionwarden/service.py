"""The authentication service: sessions, and password login on top of them."""

import functools
import hmac
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Concatenate, Generic, ParamSpec, TypeVar, assert_never
from uuid import UUID, uuid4

import structlog

from sessionwarden.config import AuthConfig
from sessionwarden.emails import fingerprint_email, is_supported_email, normalize_email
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
from sessionwarden.passwords import (
    MAX_PASSWORD_LENGTH,
    has_invalid_password_characters,
    is_hashable_password,
    password_length,
)
from sessionwarden.protocols import (
    MAX_USER_AGENT_LENGTH,
    KeyT,
    PasswordHasher,
    SessionFields,
    SessionStore,
    SessionT,
    UnitOfWork,
    UserStore,
    UserT,
    password_fields,
    session_fields,
)
from sessionwarden.rules import (
    INITIAL_REFRESH_GENERATION,
    MIN_REFRESHED_SESSION_LIFETIME,
    RefreshTokenMatch,
    calculate_new_session_expiry,
    calculate_refreshed_session_expiry,
    classify_refresh_secret,
    is_session_active,
)
from sessionwarden.tokens import (
    ParsedRefreshToken,
    TokenCodec,
    TokenPair,
    hash_refresh_secret,
    parse_refresh_token,
)

logger = structlog.get_logger()

P = ParamSpec("P")
R = TypeVar("R")
ServiceT = TypeVar("ServiceT", bound="AuthService[Any, Any, Any]")


def _storable_user_agent(user_agent: str | None) -> str | None:
    """The user agent as a session stores it: as the client sent it, or not at all.

    Cut to the column size first, so a header of any size costs the same. What is left must be
    printable ASCII, as RFC 9110 has it and browsers send it. A control character, an invisible
    one or one Postgres cannot hold comes from a script or a broken proxy, and a cleaned copy
    would show the user text the client never sent; the login goes on without a user agent.
    """

    if user_agent is None:
        return None

    cut = user_agent[:MAX_USER_AGENT_LENGTH]

    return cut if cut.isascii() and cut.isprintable() else None


def _rolls_back_on_error(
    method: Callable[Concatenate[ServiceT, P], Awaitable[R]],
) -> Callable[Concatenate[ServiceT, P], Awaitable[R]]:
    """Roll the database session back when the method fails, then raise the same error.

    For the methods that write or lock rows: a failed call leaves no half-written change in
    the application's session, and no row lock held until the application closes it. A rollback
    also expires every object the application has loaded in that session, so the checks that
    need no database run before the decorated part, and a call they turn down rolls nothing
    back. A session holding changes of the application is refused before the call, outside the
    rollback: committing them or throwing them away is the application's decision.
    Cancellation is let through without a rollback: awaiting the database in a cancelled task
    could hang it, and the application's session cleanup rolls back as it closes.
    """

    @functools.wraps(method)
    async def call_rolling_back_on_error(self: ServiceT, *args: P.args, **kwargs: P.kwargs) -> R:
        self._check_no_pending_changes()
        try:
            return await method(self, *args, **kwargs)
        except Exception:
            await self._roll_back_after_error()
            raise

    return call_rolling_back_on_error


# One page is one query; an application may set a lower limit of its own
MAX_SESSION_PAGE_LIMIT = 500
# Far more sessions than one user has, so a larger offset can only be junk. Without a bound,
# an offset past what Postgres takes as a bigint fails in the driver as a database error.
MAX_SESSION_PAGE_OFFSET = 10_000


@dataclass(frozen=True)
class ResolvedRefreshToken(Generic[SessionT]):
    user_session: SessionT
    match: RefreshTokenMatch
    now: datetime


@dataclass(frozen=True)
class SessionPage(Generic[SessionT]):
    """One page of a user's active sessions, most recently used first."""

    items: list[SessionT]
    limit: int
    offset: int
    has_more: bool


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
        """Add a session for a user whose identity is already verified, without committing it.

        For a way of signing in the application adds, such as an OAuth callback or a sign-up
        that signs the user in. It is a step of the application's own transaction rather than
        an operation of its own: the application commits once the rest of its work is done,
        and a failure anywhere before that rolls back the session along with the user. Until
        the commit, the tokens name a session the database does not hold. A user created in
        the same transaction must be flushed first, so it has its key.
        """

        tokens, _ = await self._start_session(user, user_agent=user_agent)

        return tokens

    async def authenticate(self, email: str, password: str, *, user_agent: str | None) -> TokenPair:
        email = normalize_email(email)
        # No such address can have been registered, so it fails without reaching the database or
        # Argon2. Checked first and logged without a fingerprint: an address holding a lone
        # surrogate can be neither encoded for one nor sent to the database.
        if not is_supported_email(email):
            logger.warning("user_authenticate_rejected_unsupported_email")

            raise InvalidCredentials

        # No password this long can have been set, so it fails without reaching the database or
        # Argon2; the answer does not depend on the email
        if password_length(password) > MAX_PASSWORD_LENGTH:
            logger.warning(
                "user_authenticate_rejected_password_too_long",
                email_fingerprint=self._email_fingerprint(email),
            )

            raise InvalidCredentials

        # Nor one Argon2 cannot take. Any other character goes on to Argon2: the rule for a new
        # password may have changed since this one was set.
        if not is_hashable_password(password):
            logger.warning(
                "user_authenticate_rejected_password_unencodable",
                email_fingerprint=self._email_fingerprint(email),
            )

            raise InvalidCredentials

        return await self._authenticate(email, password, user_agent=user_agent)

    @_rolls_back_on_error
    async def _authenticate(
        self, email: str, password: str, *, user_agent: str | None
    ) -> TokenPair:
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
            # Only takes the time a real check would, so the response does not tell whether the
            # email is registered
            await self._password_hasher.verify_dummy(password)
            is_password_valid = False

        if existing_user is None or not is_password_valid:
            log_fields = (
                {"user_id": self._user_store.key_of(existing_user)}
                if existing_user is not None
                else {"email_fingerprint": self._email_fingerprint(email)}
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
        await self._unit_of_work.commit()

        if rehashed_password is not None:
            logger.info("password_rehashed", user_id=user_key)

        logger.info(
            "user_authenticate_success",
            user_id=user_key,
            session_id=str(session_fields(user_session).id),
        )

        return tokens

    async def refresh(self, refresh_token: str) -> TokenPair:
        parsed_token = self._verify_refresh_token(refresh_token)
        if parsed_token is None:
            raise InvalidToken

        return await self._refresh(parsed_token)

    @_rolls_back_on_error
    async def _refresh(self, parsed_token: ParsedRefreshToken) -> TokenPair:
        resolved = await self._resolve_refresh_token(parsed_token)
        if resolved is None:
            raise InvalidToken

        user_session = resolved.user_session
        fields = session_fields(user_session)
        match = resolved.match
        now = resolved.now
        if match is RefreshTokenMatch.MISMATCH:
            await self._revoke_for_reuse(user_session, now)

            logger.warning(
                "refresh_token_reuse_detected",
                session_id=str(fields.id),
                user_id=self._session_store.user_key_of(user_session),
            )
            raise InvalidToken

        # Worked out before the session is touched: at the end of its maximum lifetime a refresh
        # would leave too little to use, and is turned down as an expired session
        expires_at = calculate_refreshed_session_expiry(
            created_at=fields.created_at, now=now, config=self._config
        )
        if expires_at - now < MIN_REFRESHED_SESSION_LIFETIME:
            self._log_session_expired(fields.id)
            raise InvalidToken

        if match is RefreshTokenMatch.CURRENT:
            fields.previous_refresh_token_hash = fields.refresh_token_hash
            fields.rotated_at = now
            fields.refresh_generation += 1
            secret = self._set_refresh_secret(fields)
        elif match is RefreshTokenMatch.PREVIOUS_IN_GRACE:
            # A replay inside the grace window gets the successor the first refresh issued, so
            # nothing is rotated. It is checked before the session is touched, because a
            # replay that cannot be served must leave the session as it was.
            replayed_secret = self._replayable_secret(fields)
            if replayed_secret is None:
                logger.warning("refresh_replay_unavailable", session_id=str(fields.id))
                raise InvalidToken
            secret = replayed_secret
        else:
            assert_never(match)

        fields.last_used_at = now
        fields.expires_at = expires_at
        tokens = self._issue_tokens(
            self._session_store.user_key_of(user_session),
            fields.id,
            secret,
            now,
            session_expires_at=expires_at,
        )

        await self._session_store.update(user_session)
        await self._unit_of_work.commit()

        logger.info("user_session_refresh_success", session_id=str(fields.id), match=match.value)

        return tokens

    @_rolls_back_on_error
    async def logout(self, refresh_token: str) -> None:
        """End the session of a refresh token; a token that names no usable session is ignored."""

        parsed_token = self._verify_refresh_token(refresh_token)
        resolved = (
            await self._resolve_refresh_token(parsed_token) if parsed_token is not None else None
        )
        if resolved is None:
            # Nothing to write, but the session may have been locked before it turned out to be
            # finished: committing ends the transaction, so the row is not held until the
            # application closes its session
            await self._unit_of_work.commit()
            return

        user_session = resolved.user_session
        fields = session_fields(user_session)
        match = resolved.match
        now = resolved.now
        if match is RefreshTokenMatch.MISMATCH:
            await self._revoke_for_reuse(user_session, now)

            logger.warning(
                "logout_token_reuse_detected",
                session_id=str(fields.id),
                user_id=self._session_store.user_key_of(user_session),
            )
            return

        fields.revoked_at = now
        fields.revoked_reason = SessionRevocationReason.LOGOUT

        await self._session_store.update(user_session)
        await self._unit_of_work.commit()

        logger.info("user_logout_success", session_id=str(fields.id), match=match.value)

    async def resolve_access_token(self, token: str) -> tuple[UserT, SessionT]:
        """The user and the active session an access token belongs to.

        Any reason to reject the token raises InvalidToken; the reason goes to the log only, so
        the application cannot tell the client which check failed.
        """

        now = self._now()
        claims = self._codec.decode_access_token(token, now=now)

        session_id = self._session_id_from_claim(claims["sid"])
        if session_id is None:
            # The token is signed, so only a holder of the key could write it: a leaked key or
            # one shared with something else. The claim itself is not logged, as it is arbitrary
            logger.warning("token_rejected_malformed_session_id")

            raise InvalidToken

        found = await self._session_store.get_active_with_user(session_id, now)
        if found is None:
            logger.warning("token_rejected_session_inactive", session_id=str(session_id))

            raise InvalidToken

        user_session, user = found
        user_key = self._session_store.user_key_of(user_session)
        # Compared as strings, the way the claim was written
        if claims["sub"] != str(user_key):
            logger.warning(
                "token_rejected_session_user_mismatch",
                session_id=str(session_id),
                user_id=user_key,
                token_user_id=claims["sub"],
            )

            raise InvalidToken

        return user, user_session

    async def change_password(
        self, user_key: KeyT, *, current_password: str, new_password: str
    ) -> None:
        """Set a new password and revoke every session of the user, the current one included."""

        self._check_new_password(new_password)

        # No password this long can have been set, and Argon2 cannot take one it has no UTF-8
        # form for, so either is wrong without asking Argon2
        if password_length(current_password) > MAX_PASSWORD_LENGTH or not is_hashable_password(
            current_password
        ):
            logger.warning("password_update_failed", user_id=user_key)

            raise CurrentPasswordIncorrect

        await self._change_password(
            user_key, current_password=current_password, new_password=new_password
        )

    @_rolls_back_on_error
    async def _change_password(
        self, user_key: KeyT, *, current_password: str, new_password: str
    ) -> None:
        existing_user = await self._user_store.get_by_key(user_key)
        if existing_user is None:
            raise UserNotFound

        # Kept apart from existing_user: the locked re-read below overwrites that object in
        # place, hash and version alike.
        verified_hash = password_fields(existing_user).hashed_password
        verified_password_version = password_fields(existing_user).password_version

        # Release the read transaction's connection before waiting for Argon2.
        await self._unit_of_work.commit()

        if not await self._password_hasher.verify(current_password, verified_hash):
            logger.warning("password_update_failed", user_id=user_key)

            raise CurrentPasswordIncorrect

        new_hashed_password = await self._password_hasher.hash(new_password)

        # Both passwords are handled without a lock so the slow hashing does not hold the user
        # row. The re-read takes the lock to serialize password changes with logins and other
        # password changes: if the password version changed after verification, the password
        # checked here is no longer the current one.
        locked_user = await self._user_store.get_by_key_for_update(user_key)
        if locked_user is None:
            raise UserNotFound

        fields = password_fields(locked_user)
        if fields.password_version != verified_password_version:
            logger.warning("password_update_rejected_password_changed", user_id=user_key)

            raise CurrentPasswordIncorrect

        now = self._now()
        fields.hashed_password = new_hashed_password
        fields.password_changed_at = now
        fields.password_version += 1

        await self._user_store.update(locked_user)
        revoked_count = await self._session_store.revoke_active(
            user_key, now=now, reason=SessionRevocationReason.PASSWORD_CHANGED
        )
        await self._unit_of_work.commit()

        logger.info("password_update_success", user_id=user_key, revoked_count=revoked_count)

    async def get_user_sessions(
        self, user_key: KeyT, *, limit: int, offset: int
    ) -> SessionPage[SessionT]:
        """Active sessions of a user, for a "where you are signed in" screen."""

        if limit < 1:
            raise ValueError("limit must be at least 1.")
        if limit > MAX_SESSION_PAGE_LIMIT:
            raise ValueError(f"limit must not exceed {MAX_SESSION_PAGE_LIMIT}.")
        if offset < 0:
            raise ValueError("offset must not be negative.")
        if offset > MAX_SESSION_PAGE_OFFSET:
            raise ValueError(f"offset must not exceed {MAX_SESSION_PAGE_OFFSET}.")

        # One row past the page tells whether another page follows, without a count query
        rows = await self._session_store.get_active_by_user(
            user_key, self._now(), limit=limit + 1, offset=offset
        )

        return SessionPage(
            items=list(rows[:limit]), limit=limit, offset=offset, has_more=len(rows) > limit
        )

    @_rolls_back_on_error
    async def revoke_session(self, user_key: KeyT, session_id: UUID) -> None:
        """Revoke one active session of the user; any other session is reported as not found."""

        # Checked before the lock: the owner never changes and an inactive session stays so, so a
        # request for another user's session or a finished one takes no lock on its row
        self._check_revocable(await self._session_store.get_by_id(session_id), user_key, now=None)

        user_session = await self._session_store.get_by_id_for_update(session_id)
        # Read after the lock, so a request that waited for it sees the time it actually acts at
        now = self._now()
        user_session = self._check_revocable(user_session, user_key, now=now)
        fields = session_fields(user_session)

        fields.revoked_at = now
        fields.revoked_reason = SessionRevocationReason.REVOKED_BY_USER

        await self._session_store.update(user_session)
        await self._unit_of_work.commit()

        logger.info("user_session_revoked", user_id=user_key, session_id=str(session_id))

    @_rolls_back_on_error
    async def revoke_other_sessions(self, user_key: KeyT, *, current_session_id: UUID) -> int:
        """Revoke every active session of the user except the current one; returns how many."""

        revoked_count = await self._session_store.revoke_active_except(
            user_key,
            keep_session_id=current_session_id,
            now=self._now(),
            reason=SessionRevocationReason.REVOKED_BY_USER,
        )
        await self._unit_of_work.commit()

        logger.info("user_sessions_revoked", user_id=user_key, revoked_count=revoked_count)

        return revoked_count

    @_rolls_back_on_error
    async def revoke_all_sessions(self, user_key: KeyT) -> int:
        """Revoke every active session of the user, the current one included; returns how many.

        For "sign out everywhere", and for an application that blocks an account: refresh stops
        working at once and resolve_access_token rejects the access tokens already issued.
        """

        revoked_count = await self._session_store.revoke_active(
            user_key, now=self._now(), reason=SessionRevocationReason.REVOKED_BY_USER
        )
        await self._unit_of_work.commit()

        logger.info("user_sessions_revoked_all", user_id=user_key, revoked_count=revoked_count)

        return revoked_count

    async def hash_new_password(self, password: str) -> str:
        """Hash a password being set, once it fits the length limits; for registration.

        Raises PasswordTooShort, PasswordTooLong or PasswordInvalidCharacters, so a new account
        meets the same policy as a password change.
        """

        self._check_new_password(password)

        return await self._password_hasher.hash(password)

    async def ensure_email_available(self, email: str) -> None:
        """Raise EmailAlreadyRegistered if the email belongs to a user; for registration.

        An address is_supported_email turns down raises ValueError: it could be registered but
        never used to sign in, and one that only looks like a stored address, with an invisible
        character in it, would pass as free. The registration schema should have turned it down.
        """

        email = normalize_email(email)
        # The address stays out of the message, which ends up in tracebacks
        if not is_supported_email(email):
            raise ValueError("email is not a supported address.")

        if await self._user_store.get_by_email(email) is not None:
            raise EmailAlreadyRegistered

    async def _start_session(
        self, user: UserT, *, user_agent: str | None
    ) -> tuple[TokenPair, SessionT]:
        now = self._now()
        user_key = self._user_store.key_of(user)

        await self._session_store.delete_expired_sessions(user_key, now)

        stored_user_agent = _storable_user_agent(user_agent)
        if user_agent is not None and stored_user_agent is None:
            # The header itself stays out of the log: it is the client's text
            logger.warning("user_session_user_agent_discarded", user_id=user_key)

        session_id = uuid4()
        secret = self._codec.derive_refresh_secret(session_id, INITIAL_REFRESH_GENERATION)
        expires_at = calculate_new_session_expiry(now=now, config=self._config)
        user_session = await self._session_store.create(
            session_id=session_id,
            user_key=user_key,
            user_agent=stored_user_agent,
            refresh_generation=INITIAL_REFRESH_GENERATION,
            refresh_token_hash=hash_refresh_secret(secret),
            created_at=now,
            last_used_at=now,
            expires_at=expires_at,
        )
        tokens = self._issue_tokens(
            user_key, session_id, secret, now, session_expires_at=expires_at
        )

        # Not committed here: password login commits itself, start_session leaves it to the
        # application
        return tokens, user_session

    def _verify_refresh_token(self, token: str) -> ParsedRefreshToken | None:
        """The parts of a well-formed token with a valid signature; checked without the database."""

        parsed_token = parse_refresh_token(token)
        if parsed_token is None:
            logger.warning("refresh_token_rejected_malformed")
            return None

        session_id, secret, signature = parsed_token
        if not self._codec.verify_refresh_token_signature(session_id, secret, signature):
            logger.warning("refresh_token_rejected_invalid_signature", session_id=str(session_id))
            return None

        return parsed_token

    async def _resolve_refresh_token(
        self, parsed_token: ParsedRefreshToken
    ) -> ResolvedRefreshToken[SessionT] | None:
        session_id, secret, _ = parsed_token

        # Turned down before the lock when it can no longer be refreshed: a missing, revoked or
        # expired session stays so, and locking it would let a stream of requests with one token
        # queue on its row, each holding a database connection while it waits
        if not self._is_refreshable(await self._session_store.get_by_id(session_id), session_id):
            return None

        user_session = await self._session_store.get_by_id_for_update(session_id)
        # Read after the lock, so a request that waited for it sees the time it actually acts at
        now = self._now()
        if user_session is None:
            # Deleted while this request waited for the lock: expired and cleaned up by a login,
            # or gone with its user
            self._log_session_not_found(session_id)
            return None
        if not self._is_refreshable(user_session, session_id, now=now):
            return None

        fields = session_fields(user_session)
        match = classify_refresh_secret(
            hash_refresh_secret(secret),
            current_hash=fields.refresh_token_hash,
            previous_hash=fields.previous_refresh_token_hash,
            rotated_at=fields.rotated_at,
            now=now,
            config=self._config,
        )

        return ResolvedRefreshToken(user_session=user_session, match=match, now=now)

    def _check_new_password(self, password: str) -> None:
        length = password_length(password)
        if length < self._config.min_password_length:
            raise PasswordTooShort(self._config.min_password_length)
        if length > MAX_PASSWORD_LENGTH:
            raise PasswordTooLong(MAX_PASSWORD_LENGTH)
        if has_invalid_password_characters(password):
            raise PasswordInvalidCharacters

    @staticmethod
    def _session_id_from_claim(session_claim: object) -> UUID | None:
        if not isinstance(session_claim, str):
            return None
        try:
            return UUID(session_claim)
        except ValueError:
            return None

    def _email_fingerprint(self, email: str) -> str:
        return fingerprint_email(email, key=self._config.email_fingerprint_key)

    def _now(self) -> datetime:
        now = self._clock()
        # .timestamp() reads a naive time as local, which would shift token expiry by the
        # server's offset from UTC
        if now.utcoffset() is None:
            raise ValueError("clock must return a timezone-aware datetime.")

        return now

    def _check_no_pending_changes(self) -> None:
        if self._unit_of_work.has_pending_changes():
            raise ValueError(
                "The database session holds changes that are not committed: commit or roll them "
                "back before calling the service."
            )

    async def _roll_back_after_error(self) -> None:
        try:
            await self._unit_of_work.rollback()
        except Exception as error:
            # Logged and dropped: the caller sees the error that failed the call, not this one.
            # Only its type: a traceback would carry, through the error being handled, the frames
            # of the failed call, with the password or refresh token in their locals.
            logger.error("transaction_rollback_failed", error_type=type(error).__name__)

    def _check_revocable(
        self, user_session: SessionT | None, user_key: KeyT, *, now: datetime | None
    ) -> SessionT:
        """The session when the user may revoke it; raises SessionNotFound otherwise."""

        if user_session is None:
            raise SessionNotFound

        if self._session_store.user_key_of(user_session) != user_key:
            logger.warning(
                "user_session_permission_denied",
                user_id=user_key,
                session_id=str(session_fields(user_session).id),
            )

            raise SessionNotFound

        fields = session_fields(user_session)
        if not is_session_active(
            revoked_at=fields.revoked_at,
            expires_at=fields.expires_at,
            now=now if now is not None else self._now(),
        ):
            raise SessionNotFound

        return user_session

    def _is_refreshable(
        self, user_session: SessionT | None, session_id: UUID, *, now: datetime | None = None
    ) -> bool:
        """Whether the session can still be refreshed; logs the reason when it cannot."""

        if user_session is None:
            self._log_session_not_found(session_id)
            return False

        fields = session_fields(user_session)
        if fields.revoked_at is not None:
            logger.warning(
                "refresh_token_used_on_revoked_session",
                session_id=str(session_id),
                revoked_reason=fields.revoked_reason,
            )
            return False

        # The same boundary as rules.is_session_active, checked apart for its own log event
        if fields.expires_at <= (now if now is not None else self._now()):
            self._log_session_expired(session_id)
            return False

        return True

    @staticmethod
    def _log_session_not_found(session_id: UUID) -> None:
        logger.warning("refresh_token_rejected_session_not_found", session_id=str(session_id))

    @staticmethod
    def _log_session_expired(session_id: UUID) -> None:
        logger.info("refresh_token_rejected_session_expired", session_id=str(session_id))

    async def _revoke_for_reuse(self, user_session: SessionT, now: datetime) -> None:
        # Commits here: the caller raises or returns right after, and the rollback at the end of
        # the request would undo a revocation that is not committed yet
        fields = session_fields(user_session)
        fields.revoked_at = now
        fields.revoked_reason = SessionRevocationReason.REUSE_DETECTED
        await self._session_store.update(user_session)
        await self._unit_of_work.commit()

    def _set_refresh_secret(self, fields: SessionFields) -> str:
        """Derive the secret of the session's current generation and store its hash."""

        secret = self._codec.derive_refresh_secret(fields.id, fields.refresh_generation)
        fields.refresh_token_hash = hash_refresh_secret(secret)

        return secret

    def _replayable_secret(self, fields: SessionFields) -> str | None:
        """Secret of the current generation, if that is the one the stored hash belongs to.

        A session whose current secret was issued at random, before secrets were derived,
        cannot hand it out again: only its hash is known.
        """

        secret = self._codec.derive_refresh_secret(fields.id, fields.refresh_generation)
        if not hmac.compare_digest(hash_refresh_secret(secret), fields.refresh_token_hash):
            return None

        return secret

    def _issue_tokens(
        self,
        user_key: KeyT,
        session_id: UUID,
        secret: str,
        now: datetime,
        *,
        session_expires_at: datetime,
    ) -> TokenPair:
        # The access token ends with its session at the latest, so expires_in tells the client
        # when it has to refresh rather than a time past which the session is gone
        access_expires_at = min(now + self._config.access_token_ttl, session_expires_at)

        return TokenPair(
            access_token=self._codec.create_access_token(
                user_id=str(user_key), session_id=session_id, now=now, expires_at=access_expires_at
            ),
            refresh_token=self._codec.create_refresh_token(session_id, secret),
            expires_in=int((access_expires_at - now).total_seconds()),
        )
