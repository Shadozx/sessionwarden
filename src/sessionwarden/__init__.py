"""Password and session authentication shared between applications.

Only the core is re-exported here; the SQLAlchemy integration is imported from
sessionwarden.sqlalchemy, so importing sessionwarden never pulls in SQLAlchemy.
"""

from sessionwarden.config import (
    MAX_REFRESH_REUSE_GRACE,
    MIN_ACCESS_TOKEN_TTL,
    MIN_PASSWORD_LENGTH_FLOOR,
    MIN_SESSION_IDLE_TTL,
    AuthConfig,
)
from sessionwarden.emails import (
    MAX_EMAIL_LENGTH,
    fingerprint_email,
    is_supported_email,
    normalize_email,
)
from sessionwarden.enums import SessionRevocationReason
from sessionwarden.errors import (
    AuthError,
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
    MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION,
    Argon2Hasher,
    has_invalid_password_characters,
    is_hashable_password,
    normalize_password,
    password_length,
)
from sessionwarden.service import (
    MAX_SESSION_PAGE_LIMIT,
    MAX_SESSION_PAGE_OFFSET,
    AuthService,
    SessionPage,
)
from sessionwarden.tokens import MAX_ACCESS_TOKEN_LENGTH, MAX_REFRESH_TOKEN_LENGTH, TokenPair

__all__ = [
    "MAX_ACCESS_TOKEN_LENGTH",
    "MAX_EMAIL_LENGTH",
    "MAX_PASSWORD_LENGTH",
    "MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION",
    "MAX_REFRESH_REUSE_GRACE",
    "MAX_REFRESH_TOKEN_LENGTH",
    "MAX_SESSION_PAGE_LIMIT",
    "MAX_SESSION_PAGE_OFFSET",
    "MIN_ACCESS_TOKEN_TTL",
    "MIN_PASSWORD_LENGTH_FLOOR",
    "MIN_SESSION_IDLE_TTL",
    "Argon2Hasher",
    "AuthConfig",
    "AuthError",
    "AuthService",
    "AuthServiceBusy",
    "CurrentPasswordIncorrect",
    "EmailAlreadyRegistered",
    "InvalidCredentials",
    "InvalidToken",
    "PasswordInvalidCharacters",
    "PasswordTooLong",
    "PasswordTooShort",
    "SessionNotFound",
    "SessionPage",
    "SessionRevocationReason",
    "TokenPair",
    "UserNotFound",
    "fingerprint_email",
    "has_invalid_password_characters",
    "is_hashable_password",
    "is_supported_email",
    "normalize_email",
    "normalize_password",
    "password_length",
]
