"""The schema the mixins create in Postgres, pinned column by column.

Applications write their migrations for this schema, so any change to it must show up here as
a deliberate edit of the expected values, which are written out rather than read from the
mixins.
"""

from typing import Any

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import DeclarativeBase

from tests.sqlalchemy.models import IntKeyUser, IntKeyUserSession, UuidKeyUser, UuidKeyUserSession

TIMESTAMP = "TIMESTAMP WITH TIME ZONE"
NOT_NULL = False
NULLABLE = True

EXPECTED_USER_COLUMNS = {
    "email": ("VARCHAR(255)", NOT_NULL),
    "hashed_password": ("VARCHAR(255)", NOT_NULL),
    "password_changed_at": (TIMESTAMP, NOT_NULL),
    "password_version": ("INTEGER", NOT_NULL),
}
EXPECTED_SESSION_COLUMNS = {
    "id": ("UUID", NOT_NULL),
    "refresh_token_hash": ("VARCHAR(64)", NOT_NULL),
    "previous_refresh_token_hash": ("VARCHAR(64)", NULLABLE),
    "refresh_generation": ("INTEGER", NOT_NULL),
    "rotated_at": (TIMESTAMP, NULLABLE),
    "user_agent": ("VARCHAR(512)", NULLABLE),
    "created_at": (TIMESTAMP, NOT_NULL),
    "last_used_at": (TIMESTAMP, NOT_NULL),
    "expires_at": (TIMESTAMP, NOT_NULL),
    "revoked_at": (TIMESTAMP, NULLABLE),
    "revoked_reason": ("sessionrevocationreason", NULLABLE),
}
EXPECTED_USER_UNIQUE_COLUMNS = ["email"]
EXPECTED_SESSION_PRIMARY_KEY = ["id"]
# As pg_get_constraintdef prints it: the definition Postgres stored, independent of how a
# SQLAlchemy version parses it back
EXPECTED_SESSION_CHECKS = {
    "check_user_session_revoked_reason_matches_revoked_at": (
        "CHECK (((revoked_at IS NULL) = (revoked_reason IS NULL)))"
    ),
}
EXPECTED_ENUMS = {
    "sessionrevocationreason": ["LOGOUT", "REUSE_DETECTED", "REVOKED_BY_USER", "PASSWORD_CHANGED"],
}

CHECK_CONSTRAINTS_QUERY = text(
    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
    "WHERE conrelid = CAST(:table AS regclass) AND contype = 'c'"
)

# Each test application adds its own columns on top of the mixins
SHAPES = [
    pytest.param(IntKeyUser, {"id", "username"}, IntKeyUserSession, {"user_id"}, id="int_key"),
    pytest.param(UuidKeyUser, {"account_id"}, UuidKeyUserSession, {"account_id"}, id="uuid_key"),
]


async def inspect_schema(engine: AsyncEngine, read: Any) -> Any:
    async with engine.connect() as connection:
        return await connection.run_sync(read)


def read_columns(connection: Connection, table: str) -> dict[str, Any]:
    return {column["name"]: column for column in inspect(connection).get_columns(table)}


def mixin_columns(
    columns: dict[str, Any], application_columns: set[str]
) -> dict[str, tuple[str, bool]]:
    return {
        name: (column["type"].compile(dialect=postgresql.dialect()), column["nullable"])
        for name, column in columns.items()
        if name not in application_columns
    }


def server_defaults(columns: dict[str, Any], names: set[str]) -> dict[str, Any]:
    return {name: columns[name]["default"] for name in names}


@pytest.mark.parametrize(("user_model", "user_columns", "session_model", "session_columns"), SHAPES)
class TestMixinSchema:
    async def test_user_mixin_adds_expected_columns(
        self,
        engine: AsyncEngine,
        user_model: type[DeclarativeBase],
        user_columns: set[str],
        session_model: type[DeclarativeBase],
        session_columns: set[str],
    ):
        columns = await inspect_schema(
            engine, lambda connection: read_columns(connection, user_model.__tablename__)
        )

        assert mixin_columns(columns, user_columns) == EXPECTED_USER_COLUMNS
        # Defaults are set in Python, so a migration has no server default to write
        assert server_defaults(columns, set(EXPECTED_USER_COLUMNS)) == dict.fromkeys(
            EXPECTED_USER_COLUMNS
        )

    async def test_session_mixin_adds_expected_columns(
        self,
        engine: AsyncEngine,
        user_model: type[DeclarativeBase],
        user_columns: set[str],
        session_model: type[DeclarativeBase],
        session_columns: set[str],
    ):
        columns = await inspect_schema(
            engine, lambda connection: read_columns(connection, session_model.__tablename__)
        )

        assert mixin_columns(columns, session_columns) == EXPECTED_SESSION_COLUMNS
        assert server_defaults(columns, set(EXPECTED_SESSION_COLUMNS)) == dict.fromkeys(
            EXPECTED_SESSION_COLUMNS
        )

    async def test_mixins_add_expected_constraints(
        self,
        engine: AsyncEngine,
        user_model: type[DeclarativeBase],
        user_columns: set[str],
        session_model: type[DeclarativeBase],
        session_columns: set[str],
    ):
        def read(connection: Connection) -> dict[str, Any]:
            inspector = inspect(connection)
            session_table = session_model.__tablename__
            return {
                "user_unique_columns": [
                    constraint["column_names"]
                    for constraint in inspector.get_unique_constraints(user_model.__tablename__)
                ],
                "session_primary_key": inspector.get_pk_constraint(session_table)[
                    "constrained_columns"
                ],
                "session_checks": {
                    name: definition
                    for name, definition in connection.execute(
                        CHECK_CONSTRAINTS_QUERY, {"table": session_table}
                    )
                },
            }

        constraints = await inspect_schema(engine, read)

        # The unique constraint's name comes from Postgres or the application's naming
        # convention, so only its columns are pinned
        assert EXPECTED_USER_UNIQUE_COLUMNS in constraints["user_unique_columns"]
        assert constraints["session_primary_key"] == EXPECTED_SESSION_PRIMARY_KEY
        assert constraints["session_checks"] == EXPECTED_SESSION_CHECKS


class TestEnumSchema:
    async def test_session_mixin_creates_expected_enum(self, engine: AsyncEngine):
        enums = await inspect_schema(engine, lambda connection: inspect(connection).get_enums())

        assert {enum["name"]: enum["labels"] for enum in enums} == EXPECTED_ENUMS
