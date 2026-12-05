"""build_auth_service: the AuthService for one request, on the application's own models."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, TypeVar

from sqlalchemy import CheckConstraint, Column, ForeignKey, Table
from sqlalchemy import inspect as inspect_model
from sqlalchemy.exc import NoInspectionAvailable, NoReferenceError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapper

from sessionwarden.config import AuthConfig
from sessionwarden.passwords import Argon2Hasher
from sessionwarden.service import AuthService
from sessionwarden.sqlalchemy.models import (
    REVOKED_REASON_CHECK_SQL,
    UserAuthMixin,
    UserSessionMixin,
    utc_now,
)
from sessionwarden.sqlalchemy.stores import (
    SqlAlchemySessionStore,
    SqlAlchemyUnitOfWork,
    SqlAlchemyUserStore,
)

UserModelT = TypeVar("UserModelT", bound=UserAuthMixin)
SessionModelT = TypeVar("SessionModelT", bound=UserSessionMixin)


@dataclass(frozen=True)
class ModelNames:
    """Attribute names of the user key and of the session's link to it."""

    user_key_name: str
    owner_name: str


def build_auth_service(
    db_session: AsyncSession,
    *,
    user_model: type[UserModelT],
    session_model: type[SessionModelT],
    config: AuthConfig,
    password_hasher: Argon2Hasher,
    clock: Callable[[], datetime] | None = None,
) -> AuthService[UserModelT, SessionModelT, Any]:
    """The service for one request, working in that request's database session.

    The models are checked on the first call and the result is kept, so calling this for
    every request costs no inspection after the first. A model that fails a check raises
    ValueError on every call. The clock defaults to the system time in UTC.
    """

    names = _names_by_models.get((user_model, session_model))
    if names is None:
        # Two requests may both inspect on the first call; they reach the same result
        names = _names_by_models[user_model, session_model] = inspect_models(
            user_model, session_model
        )
    # The service reads model fields after committing; an expired field would be reloaded
    # with lazy IO, which an async session cannot do
    if db_session.sync_session.expire_on_commit:
        raise ValueError("db_session must be created with expire_on_commit=False.")

    # The key's type cannot be read from a model class, so it stays Any; spelled out here, as
    # a type checker cannot infer it from the stores
    return AuthService[UserModelT, SessionModelT, Any](
        config=config,
        password_hasher=password_hasher,
        user_store=SqlAlchemyUserStore(
            db_session, user_model=user_model, key_name=names.user_key_name
        ),
        session_store=SqlAlchemySessionStore(
            db_session,
            session_model=session_model,
            owner_name=names.owner_name,
            user_model=user_model,
            user_key_name=names.user_key_name,
        ),
        unit_of_work=SqlAlchemyUnitOfWork(db_session),
        clock=clock if clock is not None else utc_now,
    )


# Filled only with models that passed the checks, so a failing model raises on every call
_names_by_models: dict[tuple[type[Any], type[Any]], ModelNames] = {}


def inspect_models(user_model: type[Any], session_model: type[Any]) -> ModelNames:
    """Find the user key and the session's link to it, and check what the service relies on."""

    if not issubclass(user_model, UserAuthMixin):
        raise ValueError(f"{user_model.__name__} must inherit UserAuthMixin.")
    if not issubclass(session_model, UserSessionMixin):
        raise ValueError(f"{session_model.__name__} must inherit UserSessionMixin.")

    user_mapper = _mapper_of(user_model)
    session_mapper = _mapper_of(session_model)

    # The stores lock, update and delete the rows of one table each; a model that inherits
    # another mapped model spreads its fields, or shares its table, with that model
    for model, mapper in ((user_model, user_mapper), (session_model, session_mapper)):
        if mapper.inherits is not None:
            raise ValueError(f"{model.__name__} must not inherit another mapped model.")

    if len(user_mapper.primary_key) != 1:
        raise ValueError(f"{user_model.__name__} must have a single-column primary key.")
    (user_key_column,) = user_mapper.primary_key

    session_table = session_mapper.local_table
    if not isinstance(session_table, Table):
        raise ValueError(f"{session_model.__name__} must be mapped to a table.")

    owner_columns = [
        column
        for column in session_table.columns
        if any(
            _referenced_column(session_model, foreign_key) is user_key_column
            for foreign_key in column.foreign_keys
        )
    ]
    if len(owner_columns) != 1:
        raise ValueError(
            f"{session_model.__name__} must have exactly one foreign key to "
            f"{user_model.__name__}.{user_key_column.key}; found {len(owner_columns)}."
        )
    (owner_column,) = owner_columns

    # A session with no owner would match no query of the service and never be cleaned up
    if owner_column.nullable:
        raise ValueError(f"{session_model.__name__}.{owner_column.key} must not be nullable.")

    # Every session query filters by the owner, so without an index each login, session list
    # and revocation would read the whole table. Only an index that starts with the owner
    # column serves that filter; expressions holds every element in order, an index on an
    # expression included, where columns would skip the expression.
    owner_indexes = [
        index
        for index in session_table.indexes
        if index.expressions and index.expressions[0] is owner_column
    ]
    if not owner_indexes:
        raise ValueError(
            f"{session_model.__name__}.{owner_column.key} must be indexed: declare it with "
            "index=True."
        )
    # A partial index serves only the queries that repeat its condition, and the session
    # queries do not
    if all(index.dialect_kwargs.get("postgresql_where") is not None for index in owner_indexes):
        raise ValueError(
            f"{session_model.__name__}.{owner_column.key} must have an index without a WHERE "
            "condition: a partial index serves only the queries that repeat it."
        )

    # Matched by its expression, as a naming convention may rename it
    if not any(
        isinstance(constraint, CheckConstraint)
        and str(constraint.sqltext) == REVOKED_REASON_CHECK_SQL
        for constraint in session_table.constraints
    ):
        raise ValueError(
            f"{session_model.__name__} has lost the check constraint of UserSessionMixin: a "
            "__table_args__ of its own replaces the mixin's."
        )

    return ModelNames(
        user_key_name=user_mapper.get_property_by_column(user_key_column).key,
        owner_name=session_mapper.get_property_by_column(owner_column).key,
    )


def _referenced_column(session_model: type[Any], foreign_key: ForeignKey) -> Column[Any]:
    try:
        return foreign_key.column
    except NoReferenceError as err:
        raise ValueError(
            f"{session_model.__name__}.{foreign_key.parent.key} has a foreign key to "
            f"{foreign_key.target_fullname} that SQLAlchemy cannot resolve: the tables must "
            "share one metadata, and the target must exist."
        ) from err


def _mapper_of(model: type[Any]) -> Mapper[Any]:
    try:
        return inspect_model(model)
    except NoInspectionAvailable as err:
        raise ValueError(f"{model.__name__} must be a mapped SQLAlchemy model.") from err
