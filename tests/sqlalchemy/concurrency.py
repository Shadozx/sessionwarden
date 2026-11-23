"""Helpers that run auth service calls against each other on Postgres.

Each call works in a database session of its own, as each request of an application does, so
the row locks and commits under test are the real ones.
"""

import asyncio
from collections.abc import Awaitable, Callable, Coroutine
from typing import Any, TypeVar

from pytest_mock import MockerFixture
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.pool import QueuePool

from sessionwarden.passwords import Argon2Hasher

T = TypeVar("T")
U = TypeVar("U")

# Upper bound for every wait in a concurrency test, so a deadlock fails instead of hanging
CONCURRENCY_TIMEOUT_SECONDS = 10

# Pause between two pg_stat_activity polls while waiting for lock waiters to queue
LOCK_POLL_INTERVAL_SECONDS = 0.05

# pg_stat_activity wait events of a transaction blocked on a row lock. The first waiter
# queues on the lock holder's transaction id (transactionid); every further waiter queues
# on the row itself (tuple). Table-level waits (relation) are deliberately excluded.
ROW_LOCK_WAIT_EVENTS = ["transactionid", "tuple"]


async def run_concurrently(*coroutines: Coroutine[Any, Any, Any]) -> list[Any]:
    """Run the coroutines together and wait for all of them within the shared time limit.

    The results come in the order of the coroutines; they are typed Any, as the coroutines
    racing each other return different types.

    On any exit (a failed task, a timeout, an outer cancellation) the unfinished tasks are
    cancelled and awaited within the same time limit, so they release their sessions and
    connections before the call returns.
    """
    tasks = [asyncio.create_task(coroutine) for coroutine in coroutines]

    try:
        return await asyncio.wait_for(asyncio.gather(*tasks), timeout=CONCURRENCY_TIMEOUT_SECONDS)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()

        await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True), timeout=CONCURRENCY_TIMEOUT_SECONDS
        )


async def count_row_lock_waiters(session_factory: async_sessionmaker[AsyncSession]) -> int:
    # A fresh session per call: pg_stat_activity is snapshotted once per transaction, so
    # polling inside one transaction would keep seeing the first snapshot
    async with session_factory() as session:
        waiters = await session.scalar(
            text(
                "SELECT count(*) FROM pg_stat_activity"
                " WHERE datname = current_database()"
                " AND pid <> pg_backend_pid()"
                " AND wait_event_type = 'Lock'"
                " AND wait_event = ANY(:events)"
            ),
            {"events": ROW_LOCK_WAIT_EVENTS},
        )
        return int(waiters or 0)


async def wait_for_row_lock_waiters(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    expected_waiters: int = 1,
    timeout_seconds: float = CONCURRENCY_TIMEOUT_SECONDS,
) -> None:
    """Wait until at least expected_waiters transactions are blocked on a row lock.

    Counts every such connection in the current database, so it assumes no other test
    traffic. Raises TimeoutError, never returns quietly, when the waiters do not show up.
    """
    async with asyncio.timeout(timeout_seconds):
        while await count_row_lock_waiters(session_factory) < expected_waiters:
            await asyncio.sleep(LOCK_POLL_INTERVAL_SECONDS)


class FirstCallGate:
    """Holds the first call of an async function until released, and tells when it is held.

    The held call is the one that got there first: for a call made under a row lock, that is
    the call that took the lock. Later calls pass at once, and so does the case where no
    later call comes. A release that never comes fails the held call after the time limit.
    """

    def __init__(self, *, timeout_seconds: float = CONCURRENCY_TIMEOUT_SECONDS):
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self._timeout_seconds = timeout_seconds
        self._first_call_taken = False

    def wrap(self, original: Callable[..., Awaitable[T]]) -> Callable[..., Awaitable[T]]:
        async def hold_first_call(*args: Any, **kwargs: Any) -> T:
            if not self._first_call_taken:
                self._first_call_taken = True
                self.entered.set()
                await asyncio.wait_for(self.release.wait(), timeout=self._timeout_seconds)

            return await original(*args, **kwargs)

        return hold_first_call


def hold_argon2(mocker: MockerFixture, operation: str) -> FirstCallGate:
    """Hold the first call of Argon2Hasher.verify or Argon2Hasher.hash until released."""

    gate = FirstCallGate()
    mocker.patch.object(
        Argon2Hasher,
        operation,
        autospec=True,
        side_effect=gate.wrap(getattr(Argon2Hasher, operation)),
    )

    return gate


async def count_checked_out_connections_while_held(gate: FirstCallGate, engine: AsyncEngine) -> int:
    """The connections taken from the pool while the gated call is held, then release it."""

    await asyncio.wait_for(gate.entered.wait(), timeout=CONCURRENCY_TIMEOUT_SECONDS)

    try:
        pool = engine.sync_engine.pool
        # create_async_engine pools connections in an AsyncAdaptedQueuePool, which counts them
        assert isinstance(pool, QueuePool)
        return pool.checkedout()
    finally:
        gate.release.set()


async def run_second_behind_first(
    first: Coroutine[Any, Any, T],
    second: Coroutine[Any, Any, U],
    *,
    gate: FirstCallGate,
    session_factory: async_sessionmaker[AsyncSession],
) -> tuple[T, U]:
    """Run two calls so that the first holds the row lock while the second queues behind it.

    The second starts only once the first is held by the gate, and the gate is released once
    the second is really waiting for the lock.
    """

    async def start_second_when_first_is_held() -> U:
        try:
            await asyncio.wait_for(gate.entered.wait(), timeout=CONCURRENCY_TIMEOUT_SECONDS)
        except BaseException:
            # Never started, so it must be closed or it is reported as never awaited
            second.close()
            raise

        return await second

    async def release_when_second_waits() -> None:
        try:
            await wait_for_row_lock_waiters(session_factory)
        finally:
            gate.release.set()

    first_result, second_result, _ = await run_concurrently(
        first, start_second_when_first_is_held(), release_when_second_waits()
    )

    return first_result, second_result
