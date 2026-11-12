"""Password and session authentication shared between applications.

Only the core is re-exported here; the SQLAlchemy integration is imported from
sessionwarden.sqlalchemy, so importing sessionwarden never pulls in SQLAlchemy.
"""

from sessionwarden.config import MAX_PASSWORD_LENGTH, AuthConfig
from sessionwarden.emails import fingerprint_email, is_supported_email, normalize_email
from sessionwarden.enums import SessionRevocationReason
from sessionwarden.errors import (
    AuthError,
    AuthServiceBusy,
    CurrentPasswordIncorrect,
    EmailAlreadyRegistered,
    InvalidCredentials,
    InvalidToken,
    SessionNotFound,
    UserNotFound,
)
from sessionwarden.passwords import Argon2Hasher, normalize_password
from sessionwarden.service import AuthService
from sessionwarden.tokens import TokenCodec, TokenPair

__all__ = [
    "MAX_PASSWORD_LENGTH",
    "Argon2Hasher",
    "AuthConfig",
    "AuthError",
    "AuthService",
    "AuthServiceBusy",
    "CurrentPasswordIncorrect",
    "EmailAlreadyRegistered",
    "InvalidCredentials",
    "InvalidToken",
    "SessionNotFound",
    "SessionRevocationReason",
    "TokenCodec",
    "TokenPair",
    "UserNotFound",
    "fingerprint_email",
    "is_supported_email",
    "normalize_email",
    "normalize_password",
]
