import re
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import ForeignKey, Index, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

import sessionwarden.sqlalchemy.build as build_module
from sessionwarden.config import AuthConfig
from sessionwarden.enums import SessionRevocationReason
from sessionwarden.passwords import Argon2Hasher
from sessionwarden.service import MAX_SESSION_PAGE_LIMIT, AuthService
from sessionwarden.sqlalchemy import (
    UserAuthMixin,
    UserSessionMixin,
    build_auth_service,
    revoked_reason_check,
)
from sessionwarden.sqlalchemy.build import ModelNames, inspect_models
from sessionwarden.tokens import parse_refresh_token
from tests.sqlalchemy.models import (
    IntKeyUser,
    IntKeyUserSession,
    JoinedLoadUser,
    JoinedLoadUserSession,
    MemberNote,
    UuidKeyUser,
    UuidKeyUserSession,
)

CONFIG = AuthConfig(
    secret_key="test-secret-key-that-is-long-enough-for-build",
    refresh_hmac_key="test-refresh-hmac-key-that-is-long-enough-for-build",
    refresh_secret_key="test-refresh-secret-key-that-is-long-enough-for-build",
    email_fingerprint_key="test-email-fingerprint-key-that-is-long-enough-for-build",
    issuer="test-issuer",
    audience="test-audience",
)
EMAIL = "user@example.com"
PASSWORD = "correct-horse-battery"
NEW_PASSWORD = "staple-battery-horse"
USERNAME = "user"
USER_AGENT = "build-test-agent"
# Postgres text cannot hold NUL, and UTF-8 cannot encode a lone surrogate
UNSTORABLE_USER_AGENT = "build\x00test\ud800agent"
# More than one, so the joined collection yields several rows for one user
MEMBER_NOTE_COUNT = 2
SESSION_COUNT = 2
# Smaller than SESSION_COUNT, so a page is followed by another
SESSION_PAGE_LIMIT = 1
FIRST_PAGE_OFFSET = 0


class BrokenBase(DeclarativeBase):
    pass


class PlainUser(BrokenBase):
    __tablename__ = "plain_users"

    id: Mapped[int] = mapped_column(primary_key=True)


class OwnerUser(BrokenBase, UserAuthMixin):
    __tablename__ = "owner_users"

    id: Mapped[int] = mapped_column(primary_key=True)


class CompositeKeyUser(BrokenBase, UserAuthMixin):
    __tablename__ = "composite_key_users"

    tenant_id: Mapped[int] = mapped_column(primary_key=True)
    id: Mapped[int] = mapped_column(primary_key=True)


class PlainSession(BrokenBase):
    __tablename__ = "plain_sessions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)


class SessionWithoutOwner(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_without_owner"


class SessionWithTwoOwners(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_two_owners"

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)
    created_by_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)


class SessionWithoutIndex(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_without_index"

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"))


class SessionWithOwnTableArgs(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_own_table_args"
    __table_args__ = ()

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)


def table_args_with(index: Index) -> tuple[Any, ...]:
    """An application's own __table_args__: its index plus a copy of the mixin's check."""

    return (index, revoked_reason_check())


class SessionWithExpressionIndexOnly(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_expression_index_only"
    # Lists no columns at all
    __table_args__ = table_args_with(
        Index("ix_sessions_with_expression_index_only_agent", text("lower(user_agent)"))
    )

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"))


class SessionWithMixedIndex(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_mixed_index"
    # Its columns list only user_id, but the index starts with the expression, so a filter by
    # user_id alone cannot use it
    __table_args__ = table_args_with(
        Index("ix_sessions_with_mixed_index_agent_user", text("lower(user_agent)"), "user_id")
    )

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"))


class SessionWithExtraExpressionIndex(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_extra_expression_index"
    __table_args__ = table_args_with(
        Index("ix_sessions_with_extra_expression_index_agent", text("lower(user_agent)"))
    )

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)


class SessionWithNamedIndex(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_named_index"
    # Names the column as a string, which SQLAlchemy resolves to the column itself
    __table_args__ = table_args_with(Index("ix_sessions_with_named_index_user", "user_id"))

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"))


class SessionWithCompositeIndex(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_composite_index"
    __table_args__ = table_args_with(
        Index("ix_sessions_with_composite_index_user_used", "user_id", "last_used_at")
    )

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"))


class SessionWithUnresolvedForeignKey(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_unresolved_foreign_key"

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("missing_devices.id"))


class SessionWithForeignKeyToMissingColumn(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_foreign_key_to_missing_column"

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)
    approved_by_id: Mapped[int | None] = mapped_column(ForeignKey("owner_users.missing_column"))


class UnmappedUser(UserAuthMixin):
    pass


# Joined-table inheritance: the subclass keeps its own fields in a table of its own
class JoinedUser(OwnerUser):
    __tablename__ = "joined_users"

    id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), primary_key=True)


class OwnerSession(BrokenBase, UserSessionMixin):
    __tablename__ = "owner_sessions"

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)


class JoinedSession(OwnerSession):
    __tablename__ = "joined_sessions"

    id: Mapped[uuid.UUID] = mapped_column(ForeignKey("owner_sessions.id"), primary_key=True)


class SessionWithNullableOwner(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_nullable_owner"

    user_id: Mapped[int | None] = mapped_column(ForeignKey("owner_users.id"), index=True)


def active_sessions_index(name: str) -> Index:
    """A partial index on the owner, limited to sessions not revoked."""

    return Index(name, "user_id", postgresql_where=text("revoked_at IS NULL"))


class SessionWithPartialOwnerIndex(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_partial_owner_index"
    __table_args__ = table_args_with(
        active_sessions_index("ix_sessions_with_partial_owner_index_user")
    )

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"))


class SessionWithPartialAndFullOwnerIndexes(BrokenBase, UserSessionMixin):
    __tablename__ = "sessions_with_partial_and_full_owner_indexes"
    __table_args__ = table_args_with(
        active_sessions_index("ix_sessions_with_partial_and_full_owner_indexes_user")
    )

    user_id: Mapped[int] = mapped_column(ForeignKey("owner_users.id"), index=True)


BROKEN_MODELS = [
    pytest.param(
        PlainUser,
        IntKeyUserSession,
        "PlainUser must inherit UserAuthMixin.",
        id="user_without_mixin",
    ),
    pytest.param(
        OwnerUser,
        PlainSession,
        "PlainSession must inherit UserSessionMixin.",
        id="session_without_mixin",
    ),
    pytest.param(
        UnmappedUser,
        IntKeyUserSession,
        "UnmappedUser must be a mapped SQLAlchemy model.",
        id="unmapped_user",
    ),
    pytest.param(
        CompositeKeyUser,
        SessionWithoutOwner,
        "CompositeKeyUser must have a single-column primary key.",
        id="composite_key",
    ),
    pytest.param(
        OwnerUser,
        SessionWithoutOwner,
        "SessionWithoutOwner must have exactly one foreign key to OwnerUser.id; found 0.",
        id="no_foreign_key",
    ),
    pytest.param(
        OwnerUser,
        SessionWithTwoOwners,
        "SessionWithTwoOwners must have exactly one foreign key to OwnerUser.id; found 2.",
        id="two_foreign_keys",
    ),
    pytest.param(
        OwnerUser,
        SessionWithoutIndex,
        "SessionWithoutIndex.user_id must be indexed: declare it with index=True.",
        id="foreign_key_without_index",
    ),
    pytest.param(
        OwnerUser,
        SessionWithExpressionIndexOnly,
        "SessionWithExpressionIndexOnly.user_id must be indexed: declare it with index=True.",
        id="expression_index_only",
    ),
    pytest.param(
        OwnerUser,
        SessionWithMixedIndex,
        "SessionWithMixedIndex.user_id must be indexed: declare it with index=True.",
        id="index_starting_with_expression",
    ),
    pytest.param(
        OwnerUser,
        SessionWithUnresolvedForeignKey,
        "SessionWithUnresolvedForeignKey.device_id has a foreign key to missing_devices.id that "
        "SQLAlchemy cannot resolve: the tables must share one metadata, and the target must "
        "exist.",
        id="unresolved_foreign_key",
    ),
    pytest.param(
        OwnerUser,
        SessionWithForeignKeyToMissingColumn,
        "SessionWithForeignKeyToMissingColumn.approved_by_id has a foreign key to "
        "owner_users.missing_column that SQLAlchemy cannot resolve: the tables must share one "
        "metadata, and the target must exist.",
        id="foreign_key_to_missing_column",
    ),
    pytest.param(
        OwnerUser,
        SessionWithOwnTableArgs,
        "SessionWithOwnTableArgs has lost the check constraint of UserSessionMixin: a "
        "__table_args__ of its own replaces the mixin's.",
        id="table_args_replaced",
    ),
    pytest.param(
        JoinedUser,
        OwnerSession,
        "JoinedUser must not inherit another mapped model.",
        id="user_inheriting_mapped_model",
    ),
    pytest.param(
        OwnerUser,
        JoinedSession,
        "JoinedSession must not inherit another mapped model.",
        id="session_inheriting_mapped_model",
    ),
    pytest.param(
        OwnerUser,
        SessionWithNullableOwner,
        "SessionWithNullableOwner.user_id must not be nullable.",
        id="nullable_owner",
    ),
    pytest.param(
        OwnerUser,
        SessionWithPartialOwnerIndex,
        "SessionWithPartialOwnerIndex.user_id must have an index without a WHERE condition: a "
        "partial index serves only the queries that repeat it.",
        id="partial_owner_index_only",
    ),
]

OWNER_USER_NAMES = ModelNames("id", "user_id")

OWN_TABLE_ARGS_SESSIONS = [
    pytest.param(SessionWithExtraExpressionIndex, id="extra_expression_index"),
    pytest.param(SessionWithNamedIndex, id="index_naming_column"),
    pytest.param(SessionWithCompositeIndex, id="composite_index_starting_with_owner"),
    pytest.param(SessionWithPartialAndFullOwnerIndexes, id="partial_index_beside_full_one"),
]

SHAPES = [
    pytest.param(IntKeyUser, IntKeyUserSession, ModelNames("id", "user_id"), id="int_key"),
    pytest.param(UuidKeyUser, UuidKeyUserSession, ModelNames("pk", "owner_pk"), id="uuid_key"),
    pytest.param(
        JoinedLoadUser, JoinedLoadUserSession, ModelNames("id", "member_id"), id="joined_load"
    ),
]


@pytest.fixture(scope="module")
def password_hasher() -> Iterator[Argon2Hasher]:
    hasher = Argon2Hasher(concurrency=1, max_queue=4)
    yield hasher
    hasher.shutdown()


def auth_for_int_key(
    db_session: AsyncSession, password_hasher: Argon2Hasher
) -> AuthService[IntKeyUser, IntKeyUserSession, Any]:
    return build_auth_service(
        db_session,
        user_model=IntKeyUser,
        session_model=IntKeyUserSession,
        config=CONFIG,
        password_hasher=password_hasher,
    )


def make_user(user_model: type[Any], hashed_password: str) -> Any:
    if user_model is IntKeyUser:
        return IntKeyUser(email=EMAIL, username=USERNAME, hashed_password=hashed_password)
    if user_model is JoinedLoadUser:
        # No profile, so the outer join to it finds no row
        return JoinedLoadUser(
            email=EMAIL,
            hashed_password=hashed_password,
            notes=[MemberNote() for _ in range(MEMBER_NOTE_COUNT)],
        )
    return UuidKeyUser(email=EMAIL, hashed_password=hashed_password)


class TestInspectModels:
    @pytest.mark.parametrize(("user_model", "session_model", "names"), SHAPES)
    def test_inspect_models_valid_models_returns_key_and_owner_names(
        self, user_model: type[Any], session_model: type[Any], names: ModelNames
    ):
        assert inspect_models(user_model, session_model) == names

    @pytest.mark.parametrize("session_model", OWN_TABLE_ARGS_SESSIONS)
    def test_inspect_models_own_table_args_indexes_returns_key_and_owner_names(
        self, session_model: type[Any]
    ):
        names = inspect_models(OwnerUser, session_model)

        assert names == OWNER_USER_NAMES

    @pytest.mark.parametrize(("user_model", "session_model", "message"), BROKEN_MODELS)
    def test_inspect_models_broken_models_raises_value_error(
        self, user_model: type[Any], session_model: type[Any], message: str
    ):
        with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
            inspect_models(user_model, session_model)


class TestBuildAuthService:
    @pytest.mark.parametrize(("user_model", "session_model", "message"), BROKEN_MODELS)
    def test_build_auth_service_broken_models_raises_value_error_on_every_call(
        self,
        password_hasher: Argon2Hasher,
        user_model: type[Any],
        session_model: type[Any],
        message: str,
    ):
        for _ in range(2):
            with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
                build_auth_service(
                    AsyncSession(expire_on_commit=False),
                    user_model=user_model,
                    session_model=session_model,
                    config=CONFIG,
                    password_hasher=password_hasher,
                )

    def test_build_auth_service_repeated_calls_inspect_models_once(
        self, monkeypatch: pytest.MonkeyPatch, password_hasher: Argon2Hasher
    ):
        inspected: list[tuple[type[Any], type[Any]]] = []

        def recording_inspect_models(user_model: type[Any], session_model: type[Any]) -> ModelNames:
            inspected.append((user_model, session_model))
            return inspect_models(user_model, session_model)

        monkeypatch.setattr(build_module, "_names_by_models", {})
        monkeypatch.setattr(build_module, "inspect_models", recording_inspect_models)

        for _ in range(2):
            build_auth_service(
                AsyncSession(expire_on_commit=False),
                user_model=OwnerUser,
                session_model=SessionWithNamedIndex,
                config=CONFIG,
                password_hasher=password_hasher,
            )

        assert inspected == [(OwnerUser, SessionWithNamedIndex)]

    def test_build_auth_service_session_expiring_on_commit_raises_value_error(
        self, password_hasher: Argon2Hasher
    ):
        message = "db_session must be created with expire_on_commit=False."

        with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
            build_auth_service(
                AsyncSession(expire_on_commit=True),
                user_model=IntKeyUser,
                session_model=IntKeyUserSession,
                config=CONFIG,
                password_hasher=password_hasher,
            )

    @pytest.mark.parametrize(("user_model", "session_model", "names"), SHAPES)
    async def test_build_auth_service_valid_models_serves_login_to_logout(
        self,
        db_session: AsyncSession,
        password_hasher: Argon2Hasher,
        user_model: type[Any],
        session_model: type[Any],
        names: ModelNames,
    ):
        auth = build_auth_service(
            db_session,
            user_model=user_model,
            session_model=session_model,
            config=CONFIG,
            password_hasher=password_hasher,
        )
        user = make_user(user_model, await auth.hash_new_password(PASSWORD))
        db_session.add(user)
        await db_session.commit()

        login_tokens = await auth.authenticate(EMAIL, PASSWORD, user_agent=USER_AGENT)
        resolved_user, user_session = await auth.resolve_access_token(login_tokens.access_token)
        refreshed_tokens = await auth.refresh(login_tokens.refresh_token)
        await auth.logout(refreshed_tokens.refresh_token)

        assert resolved_user is user
        assert getattr(user_session, names.owner_name) == getattr(user, names.user_key_name)
        assert user_session.user_agent == USER_AGENT
        stored_reason = await db_session.scalar(
            select(session_model.revoked_reason).where(session_model.id == user_session.id)
        )
        assert stored_reason == SessionRevocationReason.LOGOUT

    # Every shape goes from login to logout above; this covers the other queries on the shape
    # with joined relationships
    async def test_build_auth_service_joined_load_models_serve_session_list_and_password_change(
        self, db_session: AsyncSession, password_hasher: Argon2Hasher
    ):
        auth = build_auth_service(
            db_session,
            user_model=JoinedLoadUser,
            session_model=JoinedLoadUserSession,
            config=CONFIG,
            password_hasher=password_hasher,
        )
        user = make_user(JoinedLoadUser, await auth.hash_new_password(PASSWORD))
        db_session.add(user)
        await db_session.commit()
        for _ in range(SESSION_COUNT):
            await auth.authenticate(EMAIL, PASSWORD, user_agent=USER_AGENT)

        page = await auth.get_user_sessions(
            user.id, limit=SESSION_PAGE_LIMIT, offset=FIRST_PAGE_OFFSET
        )
        await auth.change_password(user.id, current_password=PASSWORD, new_password=NEW_PASSWORD)

        # The rows of the notes take no place on the page
        assert len(page.items) == SESSION_PAGE_LIMIT
        assert page.has_more
        after_change = await auth.get_user_sessions(
            user.id, limit=MAX_SESSION_PAGE_LIMIT, offset=FIRST_PAGE_OFFSET
        )
        assert after_change.items == []
        assert len(user.notes) == MEMBER_NOTE_COUNT

    async def test_build_auth_service_unstorable_user_agent_stores_none(
        self, db_session: AsyncSession, password_hasher: Argon2Hasher
    ):
        auth = build_auth_service(
            db_session,
            user_model=IntKeyUser,
            session_model=IntKeyUserSession,
            config=CONFIG,
            password_hasher=password_hasher,
        )
        db_session.add(make_user(IntKeyUser, await auth.hash_new_password(PASSWORD)))
        await db_session.commit()

        tokens = await auth.authenticate(EMAIL, PASSWORD, user_agent=UNSTORABLE_USER_AGENT)

        _, user_session = await auth.resolve_access_token(tokens.access_token)
        # scalar_one, not scalar: a missing row must fail rather than read as None
        stored_user_agent = (
            await db_session.execute(
                select(IntKeyUserSession.user_agent).where(IntKeyUserSession.id == user_session.id)
            )
        ).scalar_one()
        assert stored_user_agent is None

    # Sign-up followed by a sign-in in one transaction of the application: the flush gives the
    # user its key, which the session needs, and the application's commit saves both rows
    async def test_build_auth_service_start_session_then_application_commit_saves_both(
        self,
        db_session: AsyncSession,
        session_factory: async_sessionmaker[AsyncSession],
        password_hasher: Argon2Hasher,
    ):
        auth = auth_for_int_key(db_session, password_hasher)
        user = make_user(IntKeyUser, await auth.hash_new_password(PASSWORD))
        db_session.add(user)
        await db_session.flush()

        tokens = await auth.start_session(user, user_agent=USER_AGENT)
        await db_session.commit()

        parsed_token = parse_refresh_token(tokens.refresh_token)
        assert parsed_token is not None
        async with session_factory() as other_session:
            stored_owner = await other_session.scalar(
                select(IntKeyUserSession.user_id).where(
                    IntKeyUserSession.id == parsed_token.session_id
                )
            )
            stored_user_id = await other_session.scalar(
                select(IntKeyUser.id).where(IntKeyUser.email == EMAIL)
            )
        assert stored_user_id is not None
        assert stored_owner == stored_user_id

    # A step after the sign-in fails, and the application rolls back: neither row is saved
    async def test_build_auth_service_start_session_then_application_rollback_saves_neither(
        self,
        db_session: AsyncSession,
        session_factory: async_sessionmaker[AsyncSession],
        password_hasher: Argon2Hasher,
    ):
        auth = auth_for_int_key(db_session, password_hasher)
        user = make_user(IntKeyUser, await auth.hash_new_password(PASSWORD))
        db_session.add(user)
        await db_session.flush()

        tokens = await auth.start_session(user, user_agent=USER_AGENT)
        await db_session.rollback()

        parsed_token = parse_refresh_token(tokens.refresh_token)
        assert parsed_token is not None
        async with session_factory() as other_session:
            stored_session_id = await other_session.scalar(
                select(IntKeyUserSession.id).where(IntKeyUserSession.id == parsed_token.session_id)
            )
            stored_user_id = await other_session.scalar(
                select(IntKeyUser.id).where(IntKeyUser.email == EMAIL)
            )
        assert stored_session_id is None
        assert stored_user_id is None
