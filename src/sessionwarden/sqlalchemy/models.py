"""Mixins that add the authentication columns to the application's own models.

The application owns the tables and their migrations, declares the user key with any name
and type, and declares the session's foreign key to it. The columns below match the README
schema exactly, which a test checks: a change here is a schema change for every application.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Enum, String
from sqlalchemy.orm import Mapped, declared_attr, mapped_column, validates

from sessionwarden.emails import is_supported_email, normalize_email
from sessionwarden.enums import SessionRevocationReason
from sessionwarden.protocols import USER_AGENT_MAX_LENGTH
from sessionwarden.rules import INITIAL_PASSWORD_VERSION, INITIAL_REFRESH_GENERATION

EMAIL_MAX_LENGTH = 255
HASHED_PASSWORD_MAX_LENGTH = 255
# A SHA-256 hex digest
REFRESH_TOKEN_HASH_LENGTH = 64

REVOKED_REASON_CHECK_NAME = "check_user_session_revoked_reason_matches_revoked_at"
REVOKED_REASON_CHECK_SQL = "(revoked_at IS NULL) = (revoked_reason IS NULL)"


def revoked_reason_check() -> CheckConstraint:
    """The check of UserSessionMixin, for a session model that declares __table_args__ itself.

    Such a model replaces the mixin's __table_args__ and with it the check, which
    build_auth_service then refuses to start without. A new object on every call: a constraint
    belongs to the one table it is attached to.
    """

    return CheckConstraint(REVOKED_REASON_CHECK_SQL, name=REVOKED_REASON_CHECK_NAME)


def utc_now() -> datetime:
    return datetime.now(UTC)


class UserAuthMixin:
    email: Mapped[str] = mapped_column(String(EMAIL_MAX_LENGTH), unique=True)

    hashed_password: Mapped[str] = mapped_column(String(HASHED_PASSWORD_MAX_LENGTH))

    password_changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
    )

    # Number of the current password. Changes only when the password is changed;
    # rehashing the same password with newer parameters leaves it untouched.
    password_version: Mapped[int] = mapped_column(default=INITIAL_PASSWORD_VERSION)

    @validates("email")
    def _validate_email(self, key: str, value: str) -> str:
        if not value:
            raise ValueError("Email is required")

        normalized = normalize_email(value)

        if not is_supported_email(normalized):
            raise ValueError("Invalid email address")

        return normalized


class UserSessionMixin:
    # Part of the refresh token format, so always a UUID whatever the user key is
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)

    refresh_token_hash: Mapped[str] = mapped_column(String(REFRESH_TOKEN_HASH_LENGTH))

    previous_refresh_token_hash: Mapped[str | None] = mapped_column(
        String(REFRESH_TOKEN_HASH_LENGTH)
    )

    # Number of the current refresh secret. Every secret written to refresh_token_hash gets
    # its own number, which never repeats and never decreases.
    refresh_generation: Mapped[int] = mapped_column(default=INITIAL_REFRESH_GENERATION)

    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user_agent: Mapped[str | None] = mapped_column(String(USER_AGENT_MAX_LENGTH))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
    )

    last_used_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
    )

    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # The PG enum is named after the class, sessionrevocationreason, and stores member names
    revoked_reason: Mapped[SessionRevocationReason | None] = mapped_column(
        Enum(SessionRevocationReason)
    )

    # A function rather than a tuple: each model needs a constraint object of its own. An
    # application that declares __table_args__ of its own replaces this one, so it lists
    # revoked_reason_check() there itself.
    @declared_attr.directive
    def __table_args__(cls) -> tuple[Any, ...]:
        return (revoked_reason_check(),)
