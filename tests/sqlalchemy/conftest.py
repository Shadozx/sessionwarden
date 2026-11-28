from collections.abc import AsyncIterator, Iterator

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from testcontainers.community.postgres import PostgresContainer

from tests.sqlalchemy.models import MODEL_BASES

POSTGRES_IMAGE = "postgres:15-alpine"

# How long the cleanup DROP SCHEMA waits for a lock held by a leftover transaction
CLEANUP_LOCK_TIMEOUT_SECONDS = 5


@pytest.fixture(scope="session")
def postgres_url() -> Iterator[str]:
    with PostgresContainer(POSTGRES_IMAGE, driver="asyncpg") as postgres:
        yield postgres.get_connection_url()


@pytest.fixture
async def engine(postgres_url: str) -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine(postgres_url)

    async with engine.begin() as connection:
        for base in MODEL_BASES:
            await connection.run_sync(base.metadata.create_all)

    yield engine

    # Both shapes share the sessionrevocationreason type, which neither metadata can drop
    # while the other's tables use it. Safe only because the database is the container's:
    # never point postgres_url at a database of any other use.
    async with engine.begin() as connection:
        # Local to this transaction: a session left open by a cancelled call fails the
        # cleanup loudly instead of hanging it
        await connection.execute(
            text("SELECT set_config('lock_timeout', :value, true)"),
            {"value": f"{CLEANUP_LOCK_TIMEOUT_SECONDS}s"},
        )
        await connection.execute(text("DROP SCHEMA public CASCADE"))
        await connection.execute(text("CREATE SCHEMA public"))
    await engine.dispose()


@pytest.fixture
def session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    # As in an application: the service reads model fields after a commit, which an expired
    # object would reload with lazy IO that async sessions cannot do
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
async def db_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        yield session
