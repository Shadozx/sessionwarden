"""Password and session authentication shared between applications.

Only the core is re-exported here; the SQLAlchemy integration is imported from
sessionwarden.sqlalchemy, so importing sessionwarden never pulls in SQLAlchemy.
"""

from sessionwarden.config import AuthConfig
from sessionwarden.emails import fingerprint_email, is_supported_email, normalize_email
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
    Argon2Hasher,
    has_invalid_password_characters,
    is_hashable_password,
    normalize_password,
    password_length,
)
from sessionwarden.service import MAX_SESSION_PAGE_LIMIT, AuthService, SessionPage
from sessionwarden.tokens import TokenPair

__all__ = [
    "MAX_PASSWORD_LENGTH",
    "MAX_SESSION_PAGE_LIMIT",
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
