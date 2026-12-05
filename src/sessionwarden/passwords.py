import asyncio
import secrets
import unicodedata
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from threading import Lock
from typing import TypeVar

import structlog
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from precis_i18n import get_profile

from sessionwarden.errors import AuthServiceBusy

T = TypeVar("T")

logger = structlog.get_logger()

# Default Argon2 cost parameters, written down so that a new argon2-cffi release cannot change
# them unnoticed. The values are the defaults of argon2-cffi 25.1.0 (the RFC 9106 "low memory"
# profile). Changing any of them makes needs_rehash report every stored hash as outdated.
# The memory cost also sets the memory budget of every hashing worker.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 65536
ARGON2_PARALLELISM = 4

# The lowest cost an application may set: the OWASP minimum for Argon2id (19 MiB, two passes,
# one lane). There is no way below it: a test that needs speed should not run Argon2 at all.
ARGON2_MIN_TIME_COST = 2
ARGON2_MIN_MEMORY_COST_KIB = 19456
ARGON2_MIN_PARALLELISM = 1

# Part of the hash format rather than a cost setting, so not configurable
ARGON2_HASH_LENGTH_BYTES = 32
ARGON2_SALT_LENGTH_BYTES = 16
ARGON2_TYPE = Type.ID

# Long enough for passphrases and generated passwords
MAX_PASSWORD_LENGTH = 128
# NFC shrinks a string at most fourfold (a canonical decomposition is at most four code points),
# so a string longer than this cannot fit MAX_PASSWORD_LENGTH once normalized. It is measured
# as it is: normalizing megabytes would hold up the event loop.
MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION = 4096

# What a non-ASCII space (a no-break or an ideographic one) becomes, as RFC 8265 OpaqueString
# maps it: it looks the same, so a password copied with one is typed again with a plain space
ASCII_SPACE = " "

# Random for each hasher, so no known password matches the dummy hash
DUMMY_PASSWORD_BYTES = 32

# The RFC 8265 profile for passwords: which characters a password may hold, and its mapping
_OPAQUE_STRING = get_profile("OpaqueString")


def normalize_password(password: str) -> str:
    """Canonical Unicode form of a password, used both to hash it and to verify it.

    The mapping of RFC 8265 OpaqueString: non-ASCII spaces become the ASCII one, then NFC. Kept
    apart from its character check, so normalizing never raises.
    """

    spaces_mapped = "".join(
        ASCII_SPACE if unicodedata.category(character) == "Zs" else character
        for character in password
    )

    return unicodedata.normalize("NFC", spaces_mapped)


def password_length(password: str) -> int:
    """Length of the form that gets hashed, which is what the length limits apply to.

    A password being set must fit between AuthConfig.min_password_length and
    MAX_PASSWORD_LENGTH. A password being checked meets only the maximum: the minimum may rise
    later and must not lock out users whose passwords were set before.

    A string past MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION is too long either way, and its own
    length is returned without normalizing it.
    """

    if len(password) > MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION:
        return len(password)

    return len(normalize_password(password))


def is_hashable_password(password: str) -> bool:
    """Whether Argon2 can take the password at all: only a lone surrogate has no UTF-8 form.

    The only character check a password being checked meets. The full rule of
    has_invalid_password_characters follows the Unicode tables of the Python and precis-i18n
    running, which may change between releases, and a stored password must not stop working
    when they do.
    """

    try:
        password.encode("utf-8")
    except UnicodeEncodeError:
        return False

    return True


def has_invalid_password_characters(password: str) -> bool:
    """Whether RFC 8265 OpaqueString turns the password down for a character it holds.

    It turns down what a user could neither see nor type again: control characters, invisible
    ones (zero-width spaces, byte order mark, direction overrides), lone surrogates, private use
    and unassigned code points, noncharacters. Joiners pass only where a script needs them.

    Only for a password being set; a password being checked meets is_hashable_password instead.
    An empty password holds no such character; its length is the length check's matter.
    The service checks the length first. A caller that checks the characters first gets a
    ValueError for a string past MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION, which no password can
    be, rather than a scan of the whole string.
    """

    if not password:
        return False

    # The password stays out of the message, which ends up in tracebacks
    if len(password) > MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION:
        raise ValueError("password is too long to check its characters.")

    try:
        _OPAQUE_STRING.enforce(password)
    except UnicodeEncodeError:
        return True

    return False


class Argon2Hasher:
    """Run Argon2 in a worker pool with a limit on unfinished tasks.

    Passwords are normalized to NFC before hashing and verifying, so an application cannot
    forget to do it. Cancelled work items remain in the executor queue until a worker skips
    them (roughly 2 KB each, depending on Python and captured objects). concurrency bounds
    concurrent Argon2 memory, not the total memory retained by cancelled queue entries.
    """

    def __init__(
        self,
        *,
        concurrency: int,
        max_queue: int,
        time_cost: int = ARGON2_TIME_COST,
        memory_cost_kib: int = ARGON2_MEMORY_COST_KIB,
        parallelism: int = ARGON2_PARALLELISM,
    ):
        if concurrency <= 0:
            raise ValueError("concurrency must be greater than zero")
        if max_queue < 0:
            raise ValueError("max_queue must not be negative")
        if time_cost < ARGON2_MIN_TIME_COST:
            raise ValueError(f"time_cost must be at least {ARGON2_MIN_TIME_COST}")
        if memory_cost_kib < ARGON2_MIN_MEMORY_COST_KIB:
            raise ValueError(f"memory_cost_kib must be at least {ARGON2_MIN_MEMORY_COST_KIB}")
        if parallelism < ARGON2_MIN_PARALLELISM:
            raise ValueError(f"parallelism must be at least {ARGON2_MIN_PARALLELISM}")

        self._backend = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=ARGON2_HASH_LENGTH_BYTES,
            salt_len=ARGON2_SALT_LENGTH_BYTES,
            type=ARGON2_TYPE,
        )
        # Computed from this backend rather than hardcoded: a fixed hash would keep the parameters
        # it was made with, and a failed login for an unknown email would stop costing the same.
        self._dummy_password_hash = self._backend.hash(secrets.token_urlsafe(DUMMY_PASSWORD_BYTES))
        self._executor = ThreadPoolExecutor(
            max_workers=concurrency, thread_name_prefix="password-hash"
        )
        self._capacity = concurrency + max_queue
        self._pending_count = 0
        self._lock = Lock()

    async def hash(self, password: str) -> str:
        return await self._run(partial(self._hash_password, normalize_password(password)))

    async def verify(self, plain_password: str, hashed_password: str) -> bool:
        normalized_password = normalize_password(plain_password)
        try:
            return await self._run(
                partial(self._verify_password, normalized_password, hashed_password)
            )
        except (InvalidHashError, VerificationError):
            # Logged here, not in the worker: the pool does not carry the request's context
            # variables, so an event from the worker could not be tied to the request
            logger.error("password_hash_invalid")
            # A broken hash fails before Argon2 runs. The dummy check spends the time a real one
            # takes, so a quick answer does not tell which account holds a broken hash. Run
            # directly rather than through verify_dummy, which goes through verify again.
            await self._run(
                partial(self._verify_password, normalized_password, self._dummy_password_hash)
            )
            return False

    async def verify_dummy(self, plain_password: str) -> None:
        """Spend the time a real check takes, for a login with no stored hash to check against.

        Returns nothing, so a caller cannot let anyone in on its result.
        """

        await self.verify(plain_password, self._dummy_password_hash)

    def needs_rehash(self, hashed_password: str) -> bool:
        # Only parses the hash string and compares parameters, no Argon2 runs, so it stays
        # out of the worker pool and cannot hit a full queue.
        return self._backend.check_needs_rehash(hashed_password)

    async def _run(self, operation: Callable[[], T]) -> T:
        with self._lock:
            if self._pending_count >= self._capacity:
                raise AuthServiceBusy(self._pending_count)
            self._pending_count += 1

        try:
            concurrent_future = self._executor.submit(operation)
        except BaseException:
            self._release_slot()
            raise

        # A completed future invokes this immediately, so registration must be outside the lock.
        concurrent_future.add_done_callback(lambda _: self._release_slot())
        try:
            return await asyncio.wrap_future(concurrent_future)
        except asyncio.CancelledError:
            # wrap_future forwards cancellation on a later event-loop iteration. Cancel here
            # to release a queued slot synchronously; running work keeps its slot until done.
            concurrent_future.cancel()
            raise

    def _release_slot(self) -> None:
        with self._lock:
            self._pending_count -= 1

    def _hash_password(self, password: str) -> str:
        return self._backend.hash(password)

    def _verify_password(self, plain_password: str, hashed_password: str) -> bool:
        try:
            return self._backend.verify(hashed_password, plain_password)
        except VerifyMismatchError:
            # Caught here, as it is a VerificationError too; a hash that cannot be parsed
            # raises on, for verify to log
            return False

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True)
