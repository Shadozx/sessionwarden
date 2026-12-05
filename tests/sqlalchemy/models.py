"""Three application shapes the SQLAlchemy layer must serve alike.

The first mirrors the application the library was extracted from: an integer key named id and
a session link named user_id. The second uses a UUID key named pk and a link named owner_pk,
both stored in columns named account_id, so the tests show the library relies on neither the
names nor the type, and that it uses attribute names where they differ from column names. Its
session model declares __table_args__ of its own, with an index that starts with the owner
column and the mixin's check listed again. The third carries relationships of its own, all
loaded with lazy="joined": an optional profile and a collection of notes on the user, and the
user on the session through an inner join, which reaches both. Each shape has a metadata of
its own.
"""

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, Index, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from sessionwarden.sqlalchemy import UserAuthMixin, UserSessionMixin, revoked_reason_check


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
    __table_args__ = (
        Index("ix_account_sessions_account_id_expires_at", "account_id", "expires_at"),
        revoked_reason_check(),
    )

    owner_pk: Mapped[uuid.UUID] = mapped_column(
        "account_id", ForeignKey("accounts.account_id", ondelete="CASCADE")
    )


class JoinedLoadBase(DeclarativeBase):
    pass


class JoinedLoadUser(JoinedLoadBase, UserAuthMixin):
    __tablename__ = "members"

    id: Mapped[int] = mapped_column(primary_key=True)
    profile: Mapped["MemberProfile | None"] = relationship(lazy="joined")
    notes: Mapped[list["MemberNote"]] = relationship(lazy="joined")


class MemberProfile(JoinedLoadBase):
    __tablename__ = "member_profiles"

    id: Mapped[int] = mapped_column(primary_key=True)
    member_id: Mapped[int] = mapped_column(
        ForeignKey("members.id", ondelete="CASCADE"), unique=True
    )


class MemberNote(JoinedLoadBase):
    __tablename__ = "member_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    member_id: Mapped[int] = mapped_column(ForeignKey("members.id", ondelete="CASCADE"))


class JoinedLoadUserSession(JoinedLoadBase, UserSessionMixin):
    __tablename__ = "member_sessions"

    member_id: Mapped[int] = mapped_column(ForeignKey("members.id", ondelete="CASCADE"), index=True)
    member: Mapped[JoinedLoadUser] = relationship(lazy="joined", innerjoin=True)


MODEL_BASES = (IntKeyBase, UuidKeyBase, JoinedLoadBase)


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
