"""Password and session authentication shared between applications.

Only the core is re-exported here; the SQLAlchemy integration is imported from
sessionwarden.sqlalchemy, so importing sessionwarden never pulls in SQLAlchemy.
"""

from sessionwarden.config import MAX_PASSWORD_LENGTH, AuthConfig
from sessionwarden.emails import is_supported_email, normalize_email
from sessionwarden.enums import SessionRevocationReason
from sessionwarden.errors import (
    AuthError,
    AuthServiceBusy,
    CurrentPasswordIncorrect,
    EmailAlreadyRegistered,
    InvalidCredentials,
    InvalidToken,
    SessionNotFound,
)

__all__ = [
    "MAX_PASSWORD_LENGTH",
    "AuthConfig",
    "AuthError",
    "AuthServiceBusy",
    "CurrentPasswordIncorrect",
    "EmailAlreadyRegistered",
    "InvalidCredentials",
    "InvalidToken",
    "SessionNotFound",
    "SessionRevocationReason",
    "is_supported_email",
    "normalize_email",
]
