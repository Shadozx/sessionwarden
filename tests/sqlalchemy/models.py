"""Two application shapes the SQLAlchemy layer must serve alike.

The first mirrors the source: an integer key named id and a session link named user_id. The
second uses a UUID key named pk and a link named owner_pk, both stored in columns named
account_id, so the tests show the library relies on neither the names nor the type, and that
it uses attribute names where they differ from column names. Each shape has a metadata of its
own.
"""

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from sessionwarden.sqlalchemy import UserAuthMixin, UserSessionMixin


class IntKeyBase(DeclarativeBase):
    pass


class IntKeyUser(IntKeyBase, UserAuthMixin):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)


class IntKeyUserSession(IntKeyBase, UserSessionMixin):
    __tablename__ = "user_sessions"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)


class UuidKeyBase(DeclarativeBase):
    pass


class UuidKeyUser(UuidKeyBase, UserAuthMixin):
    __tablename__ = "accounts"

    pk: Mapped[uuid.UUID] = mapped_column("account_id", primary_key=True, default=uuid.uuid4)


class UuidKeyUserSession(UuidKeyBase, UserSessionMixin):
    __tablename__ = "account_sessions"

    owner_pk: Mapped[uuid.UUID] = mapped_column(
        "account_id", ForeignKey("accounts.account_id", ondelete="CASCADE"), index=True
    )


MODEL_BASES = (IntKeyBase, UuidKeyBase)


if TYPE_CHECKING:
    from sessionwarden.protocols import PasswordFields, SessionFields

    # Checked by mypy only: models built on the mixins carry the fields the service reaches
    # through password_fields and session_fields
    def _check_fields(
        int_user: IntKeyUser,
        int_session: IntKeyUserSession,
        uuid_user: UuidKeyUser,
        uuid_session: UuidKeyUserSession,
    ) -> None:
        _int_password_fields: PasswordFields = int_user
        _int_session_fields: SessionFields = int_session
        _uuid_password_fields: PasswordFields = uuid_user
        _uuid_session_fields: SessionFields = uuid_session
