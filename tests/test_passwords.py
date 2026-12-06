import asyncio
import random
import time
import unicodedata
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event, Lock, get_ident
from unittest.mock import patch

import pytest
from argon2 import Parameters, PasswordHasher, extract_parameters, profiles
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import ARGON2_VERSION
from precis_i18n import get_profile
from pytest_mock import MockerFixture
from structlog.contextvars import bound_contextvars, merge_contextvars
from structlog.testing import capture_logs

from sessionwarden import passwords
from sessionwarden.errors import AuthServiceBusy
from sessionwarden.passwords import (
    ARGON2_HASH_LENGTH_BYTES,
    ARGON2_MEMORY_COST_KIB,
    ARGON2_MIN_MEMORY_COST_KIB,
    ARGON2_MIN_PARALLELISM,
    ARGON2_MIN_TIME_COST,
    ARGON2_PARALLELISM,
    ARGON2_SALT_LENGTH_BYTES,
    ARGON2_TIME_COST,
    ARGON2_TYPE,
    MAX_PASSWORD_LENGTH,
    MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION,
    Argon2Hasher,
    _HashTask,
    has_invalid_password_characters,
    is_hashable_password,
    normalize_password,
    password_length,
)

TEST_PASSWORD = "test-password"
TEST_PASSWORD_HASH = "test-password-hash"
WRONG_PASSWORD = "wrong-password"
INVALID_PASSWORD_HASH = "invalid-hash"
WORKER_TIMEOUT_SECONDS = 5
WAITING_PASSWORD = "waiting-password"
DROPPED_PASSWORD = "dropped-password"
FAILING_PASSWORD = "failing-password"
SHUT_DOWN_MESSAGE = "cannot schedule new futures after shutdown"
# Waves of requests dropped while they wait, as a client that drops its logins would send
DROPPED_WAVES = 20
CALLS_PER_EVENT_LOOP = 5
# Random drops at moments around the hand-over to the pool; the seed keeps a failure
# repeatable
STRESS_SEED = 7
STRESS_CALLS = 300
STRESS_CONCURRENCY = 2
STRESS_DROP_SHARE = 0.33
STRESS_DROP_DELAYS_SECONDS = (0, 0, 0.0005, 0.002)
STRESS_HASH_SECONDS = 0.001
STRESS_TIMEOUT_SECONDS = 30

EXPECTED_MAX_PASSWORD_LENGTH = 128
EXPECTED_ARGON2_TIME_COST = 3
EXPECTED_ARGON2_MEMORY_COST_KIB = 65536
EXPECTED_ARGON2_PARALLELISM = 4
EXPECTED_ARGON2_MIN_TIME_COST = 2
EXPECTED_ARGON2_MIN_MEMORY_COST_KIB = 19456
EXPECTED_ARGON2_MIN_PARALLELISM = 1
CUSTOM_TIME_COST = EXPECTED_ARGON2_TIME_COST + 1

OUTDATED_PARAMETERS = profiles.CHEAPEST
# Made by argon2-cffi 25.1.0 with its defaults, before the parameters were written down
LIBRARY_DEFAULT_PASSWORD_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$xTG0jtSXBo1s0zjGzMVedA$"
    "ML4R668SfdHu81x70RhEapqM+lwTVI3Y+5hDg8VwToI"
)
# Made once by the hasher this module was extracted from, so passwords stored
# before the extraction keep working and are not rehashed
ORIGINAL_PASSWORD = "compatibility-vector-password"
ORIGINAL_PASSWORD_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$FUq5iG/1s8u1ZiRwif6Grg$"
    "HFfw6qwYsW90NyF9RJ+hiolGXyOhMAbmqnihRFe9TOA"
)
# An Argon2 hash with its digest cut short: argon2 reads it as Argon2, then fails to decode
# it, raising VerificationError rather than InvalidHashError
DAMAGED_ARGON2_PASSWORD_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$xTG0jtSXBo1s0zjGzMVedA$ML4R668SfdHu81x70RhEapqM+lwTVI3Y+5h"
)
INVALID_HASH_LOG = {"event": "password_hash_invalid", "log_level": "error"}
REQUEST_ID = "test-request-id"

# The first unassigned code point of the Python running, found rather than written down:
# a code point written here could be assigned by a later Unicode version
UNASSIGNED_CHARACTER = next(
    chr(code_point)
    for code_point in range(0x10000, 0x110000)
    if unicodedata.category(chr(code_point)) == "Cn"
)
# "I want" in Persian: the zero-width non-joiner is part of how the word is written, and Persian
# keyboards have a key for it
PERSIAN_WORD_WITH_NON_JOINER = "می\u200cخواهم"
SPACED_PASSWORD = "correct horse battery staple"

# "é" as one code point and as "e" followed by a combining acute accent
COMPOSED_PASSWORD = "passéword"
DECOMPOSED_PASSWORD = "passéword"
# Two code points that NFC composes into one
DECOMPOSED_ACCENTED_E = "e\u0301"


class BlockingPasswordBackend:
    def __init__(self, concurrency: int):
        self.concurrency = concurrency
        self.release = Event()
        self.started = Event()
        self.lock = Lock()
        self.passwords: list[str] = []
        self.thread_ids: list[int] = []
        self.active = 0
        self.max_active = 0

    def hash(self, password: str) -> str:
        with self.lock:
            self.passwords.append(password)
            self.thread_ids.append(get_ident())
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            if self.active == self.concurrency:
                self.started.set()
        try:
            if not self.release.wait(WORKER_TIMEOUT_SECONDS):
                raise TimeoutError("Test did not release the password worker")
            return TEST_PASSWORD_HASH
        finally:
            with self.lock:
                self.active -= 1

    def verify(self, hash: str, password: str) -> bool:
        return self.hash(password) == hash

    def check_needs_rehash(self, hash: str) -> bool:
        return False


class FailingPasswordBackend(BlockingPasswordBackend):
    """Blocks like its parent, then fails for one password."""

    def __init__(self, concurrency: int, failing_password: str):
        super().__init__(concurrency)
        self.failing_password = failing_password

    def hash(self, password: str) -> str:
        password_hash = super().hash(password)
        if password == self.failing_password:
            raise RuntimeError("Backend failed")
        return password_hash


class SleepingPasswordBackend:
    """Takes a fixed time per hash, as Argon2 would, without blocking on the test."""

    def __init__(self, seconds: float):
        self.seconds = seconds

    def hash(self, password: str) -> str:
        time.sleep(self.seconds)
        return TEST_PASSWORD_HASH

    def check_needs_rehash(self, hash: str) -> bool:
        return False


@pytest.fixture
def hasher_factory(monkeypatch: pytest.MonkeyPatch):
    hashers = []

    def factory(*, concurrency=1, max_queue=0, backend=None, **cost_parameters):
        with monkeypatch.context() as patched:
            if backend is not None:
                # The hasher builds its argon2 backend itself, so the test swaps the class it
                # builds it from
                patched.setattr(passwords, "PasswordHasher", lambda **_: backend)
            if isinstance(backend, BlockingPasswordBackend):
                # The constructor hashes a dummy password at once, and a blocking backend would
                # hang there
                with patch.object(backend, "hash", return_value=TEST_PASSWORD_HASH):
                    hasher = Argon2Hasher(concurrency=concurrency, max_queue=max_queue)
            else:
                hasher = Argon2Hasher(
                    concurrency=concurrency, max_queue=max_queue, **cost_parameters
                )
        hashers.append((hasher, backend))
        return hasher

    yield factory

    for hasher, backend in hashers:
        if isinstance(backend, BlockingPasswordBackend):
            backend.release.set()
        hasher.shutdown()


async def wait_for_workers(backend: BlockingPasswordBackend) -> None:
    assert await asyncio.to_thread(backend.started.wait, WORKER_TIMEOUT_SECONDS)


class TestNormalizePassword:
    def test_normalize_password_decomposed_password_returns_composed_password(self):
        assert normalize_password(DECOMPOSED_PASSWORD) == COMPOSED_PASSWORD

    def test_normalize_password_composed_password_returns_same_password(self):
        assert normalize_password(COMPOSED_PASSWORD) == COMPOSED_PASSWORD

    def test_normalize_password_returns_nfc_form(self):
        assert unicodedata.is_normalized("NFC", normalize_password(DECOMPOSED_PASSWORD))

    @pytest.mark.parametrize(
        "space",
        [
            pytest.param("\u00a0", id="no_break_space"),
            pytest.param("\u3000", id="ideographic_space"),
            pytest.param("\u2003", id="em_space"),
        ],
    )
    def test_normalize_password_non_ascii_space_returns_ascii_space(self, space: str):
        assert normalize_password(SPACED_PASSWORD.replace(" ", space)) == SPACED_PASSWORD

    @pytest.mark.parametrize(
        "password",
        [
            pytest.param(DECOMPOSED_PASSWORD, id="decomposed"),
            pytest.param("test\u00a0password", id="no_break_space"),
            pytest.param(PERSIAN_WORD_WITH_NON_JOINER, id="non_joiner"),
        ],
    )
    def test_normalize_password_allowed_password_returns_opaque_string_form(self, password: str):
        # The hash is made from this form, so it must be the one RFC 8265 defines
        assert normalize_password(password) == get_profile("OpaqueString").enforce(password)


class TestIsHashablePassword:
    @pytest.mark.parametrize(
        "password",
        [
            pytest.param(TEST_PASSWORD, id="ascii"),
            pytest.param("password-\U0001f512", id="emoji"),
            # Not allowed in a new password, yet Argon2 takes them
            pytest.param("test\x00password", id="nul"),
            pytest.param("test​password", id="zero_width_space"),
            pytest.param(f"test{UNASSIGNED_CHARACTER}password", id="unassigned"),
            pytest.param("", id="empty"),
        ],
    )
    def test_is_hashable_password_encodable_password_returns_true(self, password: str):
        assert is_hashable_password(password) is True

    @pytest.mark.parametrize(
        "password",
        [
            pytest.param("test\ud800password", id="high_surrogate"),
            pytest.param("test\udfffpassword", id="low_surrogate"),
        ],
    )
    def test_is_hashable_password_lone_surrogate_returns_false(self, password: str):
        assert is_hashable_password(password) is False


class TestHasInvalidPasswordCharacters:
    @pytest.mark.parametrize(
        "password",
        [
            pytest.param(TEST_PASSWORD, id="ascii"),
            pytest.param(SPACED_PASSWORD, id="spaces"),
            pytest.param("правильний-кінь-батарея", id="cyrillic"),
            pytest.param("password-\U0001f512", id="emoji"),
            # Mapped to the ASCII space rather than turned down
            pytest.param("test\u00a0password", id="no_break_space"),
            pytest.param("test\u3000password", id="ideographic_space"),
            pytest.param(PERSIAN_WORD_WITH_NON_JOINER, id="non_joiner_where_a_script_needs_it"),
            # A Braille cell, typed on a Braille keyboard
            pytest.param("test\u2800password", id="braille_pattern_blank"),
            pytest.param("", id="empty"),
        ],
    )
    def test_has_invalid_password_characters_allowed_characters_returns_false(self, password: str):
        assert has_invalid_password_characters(password) is False

    @pytest.mark.parametrize(
        "password",
        [
            pytest.param("test\x00password", id="nul"),
            pytest.param("test\tpassword", id="tab"),
            pytest.param("test\npassword", id="newline"),
            pytest.param("test\x1bpassword", id="escape"),
            pytest.param("test\x7fpassword", id="delete"),
            pytest.param("test\x85password", id="c1_control"),
            pytest.param("test\ud800password", id="lone_surrogate"),
            pytest.param("test\u200bpassword", id="zero_width_space"),
            pytest.param("test\u200dpassword", id="joiner_where_no_script_needs_it"),
            pytest.param("test\ufeffpassword", id="byte_order_mark"),
            pytest.param("test\u202epassword", id="right_to_left_override"),
            pytest.param("test\u2028password", id="line_separator"),
            pytest.param("test\u2029password", id="paragraph_separator"),
            pytest.param("test\u3164password", id="hangul_filler"),
            pytest.param("test\u034fpassword", id="combining_grapheme_joiner"),
            pytest.param("test\ufe0fpassword", id="variation_selector"),
            pytest.param("test\U000e0100password", id="supplementary_variation_selector"),
            pytest.param("test\ue000password", id="private_use"),
            pytest.param("test\ufdd0password", id="noncharacter_block"),
            pytest.param("test\ufffepassword", id="noncharacter_plane_end"),
            pytest.param("test\U0010ffffpassword", id="noncharacter_last_plane_end"),
            pytest.param(f"test{UNASSIGNED_CHARACTER}password", id="unassigned"),
        ],
    )
    def test_has_invalid_password_characters_invalid_character_returns_true(self, password: str):
        assert has_invalid_password_characters(password) is True

    def test_has_invalid_password_characters_at_normalization_limit_checks_characters(self):
        password = "p" * MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION

        assert has_invalid_password_characters(password) is False

    # A schema may check the characters before the length; no password is that long anyway
    def test_has_invalid_password_characters_past_normalization_limit_raises_value_error(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        password = "p" * (MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION + 1)
        message = "password is too long to check its characters."

        def fail_enforce(password: str) -> str:
            raise AssertionError("scanned a password that is too long either way")

        monkeypatch.setattr(passwords._OPAQUE_STRING, "enforce", fail_enforce)

        with pytest.raises(ValueError, match=f"^{message}$"):
            has_invalid_password_characters(password)


class TestPasswordLength:
    def test_password_length_limit_equals_documented_value(self):
        assert MAX_PASSWORD_LENGTH == EXPECTED_MAX_PASSWORD_LENGTH

    def test_password_length_composed_password_returns_character_count(self):
        assert password_length(COMPOSED_PASSWORD) == len(COMPOSED_PASSWORD)

    def test_password_length_decomposed_password_returns_composed_length(self):
        assert len(DECOMPOSED_PASSWORD) > len(COMPOSED_PASSWORD)

        assert password_length(DECOMPOSED_PASSWORD) == len(COMPOSED_PASSWORD)

    def test_password_length_decomposed_at_normalization_limit_returns_composed_length(self):
        repeat_count = MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION // len(DECOMPOSED_ACCENTED_E)
        password = DECOMPOSED_ACCENTED_E * repeat_count
        assert len(password) == MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION

        assert password_length(password) == repeat_count

    def test_password_length_past_normalization_limit_returns_length_without_normalizing(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        password = "p" * (MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION + 1)

        def fail_normalization(password: str) -> str:
            raise AssertionError("normalized a password that is too long either way")

        monkeypatch.setattr(passwords, "normalize_password", fail_normalization)

        assert password_length(password) == len(password)

    def test_password_length_normalization_limit_keeps_room_for_fourfold_shrink(self):
        # A string at the limit still shrinks to more than the maximum at worst
        assert MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION / 4 > MAX_PASSWORD_LENGTH


class TestArgon2Hasher:
    class TestInit:
        @pytest.mark.parametrize(
            ("concurrency", "max_queue"),
            [
                pytest.param(0, 0, id="zero_concurrency"),
                pytest.param(-1, 0, id="negative_concurrency"),
                pytest.param(1, -1, id="negative_max_queue"),
            ],
        )
        def test_init_invalid_limits_raises_value_error(self, concurrency, max_queue):
            with pytest.raises(ValueError):
                Argon2Hasher(concurrency=concurrency, max_queue=max_queue)

        def test_init_default_cost_parameters_equal_pinned_values(self):
            assert ARGON2_TIME_COST == EXPECTED_ARGON2_TIME_COST
            assert ARGON2_MEMORY_COST_KIB == EXPECTED_ARGON2_MEMORY_COST_KIB
            assert ARGON2_PARALLELISM == EXPECTED_ARGON2_PARALLELISM

        def test_init_cost_floors_equal_owasp_minimum(self):
            assert ARGON2_MIN_TIME_COST == EXPECTED_ARGON2_MIN_TIME_COST
            assert ARGON2_MIN_MEMORY_COST_KIB == EXPECTED_ARGON2_MIN_MEMORY_COST_KIB
            assert ARGON2_MIN_PARALLELISM == EXPECTED_ARGON2_MIN_PARALLELISM

        @pytest.mark.parametrize(
            ("parameter_name", "floor"),
            [
                pytest.param("time_cost", ARGON2_MIN_TIME_COST, id="time_cost"),
                pytest.param("memory_cost_kib", ARGON2_MIN_MEMORY_COST_KIB, id="memory_cost"),
                pytest.param("parallelism", ARGON2_MIN_PARALLELISM, id="parallelism"),
            ],
        )
        def test_init_cost_below_floor_raises_value_error(self, parameter_name: str, floor: int):
            message = f"{parameter_name} must be at least {floor}"

            with pytest.raises(ValueError, match=f"^{message}$"):
                Argon2Hasher(concurrency=1, max_queue=0, **{parameter_name: floor - 1})

        async def test_init_cost_at_floors_returns_hash_with_floor_parameters(self, hasher_factory):
            hasher = hasher_factory(
                time_cost=ARGON2_MIN_TIME_COST,
                memory_cost_kib=ARGON2_MIN_MEMORY_COST_KIB,
                parallelism=ARGON2_MIN_PARALLELISM,
            )

            parameters = extract_parameters(await hasher.hash(TEST_PASSWORD))

            assert parameters.time_cost == ARGON2_MIN_TIME_COST
            assert parameters.memory_cost == ARGON2_MIN_MEMORY_COST_KIB
            assert parameters.parallelism == ARGON2_MIN_PARALLELISM

        def test_init_two_hashers_hash_different_dummy_passwords(
            self, hasher_factory, mocker: MockerFixture
        ):
            backends = [mocker.Mock(), mocker.Mock()]
            for backend in backends:
                hasher_factory(backend=backend)

            first_dummy_password, second_dummy_password = (
                backend.hash.call_args.args[0] for backend in backends
            )
            assert first_dummy_password != second_dummy_password

    class TestHash:
        async def test_hash_returns_hash_with_pinned_parameters(self, hasher_factory):
            hasher = hasher_factory()
            expected_parameters = Parameters(
                type=ARGON2_TYPE,
                version=ARGON2_VERSION,
                salt_len=ARGON2_SALT_LENGTH_BYTES,
                hash_len=ARGON2_HASH_LENGTH_BYTES,
                time_cost=ARGON2_TIME_COST,
                memory_cost=ARGON2_MEMORY_COST_KIB,
                parallelism=ARGON2_PARALLELISM,
            )

            hashed_password = await hasher.hash(TEST_PASSWORD)

            assert extract_parameters(hashed_password) == expected_parameters

        async def test_hash_custom_time_cost_returns_hash_with_custom_time_cost(
            self, hasher_factory
        ):
            hasher = hasher_factory(time_cost=CUSTOM_TIME_COST)

            hashed_password = await hasher.hash(TEST_PASSWORD)

            assert extract_parameters(hashed_password).time_cost == CUSTOM_TIME_COST

    class TestVerify:
        async def test_verify_round_trip_returns_true_only_for_match(self, hasher_factory):
            hasher = hasher_factory()

            hashed_password = await hasher.hash(TEST_PASSWORD)

            assert hashed_password != TEST_PASSWORD
            assert await hasher.verify(TEST_PASSWORD, hashed_password)
            assert not await hasher.verify(WRONG_PASSWORD, hashed_password)
            assert not await hasher.verify(TEST_PASSWORD, INVALID_PASSWORD_HASH)

        @pytest.mark.parametrize(
            "stored_hash",
            [
                pytest.param(INVALID_PASSWORD_HASH, id="not_argon2"),
                pytest.param(DAMAGED_ARGON2_PASSWORD_HASH, id="damaged_argon2"),
            ],
        )
        async def test_verify_unparsable_hash_returns_false_and_logs_event(
            self, hasher_factory, stored_hash: str
        ):
            hasher = hasher_factory()

            with capture_logs() as logs:
                is_password_valid = await hasher.verify(TEST_PASSWORD, stored_hash)

            assert not is_password_valid
            assert logs == [INVALID_HASH_LOG]

        # A broken hash fails before Argon2 runs, so without the dummy check a quick answer would
        # tell which account holds one
        @pytest.mark.parametrize(
            "error",
            [
                pytest.param(InvalidHashError(), id="not_argon2"),
                pytest.param(VerificationError(), id="damaged_argon2"),
            ],
        )
        async def test_verify_unparsable_hash_runs_dummy_check(
            self, hasher_factory, mocker: MockerFixture, error: Exception
        ):
            backend = mocker.Mock()
            backend.hash.return_value = TEST_PASSWORD_HASH
            backend.verify.side_effect = [error, VerifyMismatchError()]
            hasher = hasher_factory(backend=backend)

            is_password_valid = await hasher.verify(TEST_PASSWORD, INVALID_PASSWORD_HASH)

            assert not is_password_valid
            assert backend.verify.call_args_list == [
                mocker.call(INVALID_PASSWORD_HASH, TEST_PASSWORD),
                mocker.call(TEST_PASSWORD_HASH, TEST_PASSWORD),
            ]

        async def test_verify_unparsable_hash_logs_event_with_request_context(self, hasher_factory):
            hasher = hasher_factory()

            with (
                bound_contextvars(request_id=REQUEST_ID),
                capture_logs(processors=[merge_contextvars]) as logs,
            ):
                await hasher.verify(TEST_PASSWORD, DAMAGED_ARGON2_PASSWORD_HASH)

            assert logs == [{**INVALID_HASH_LOG, "request_id": REQUEST_ID}]

        async def test_verify_wrong_password_logs_nothing(self, hasher_factory):
            hasher = hasher_factory()
            hashed_password = await hasher.hash(TEST_PASSWORD)

            with capture_logs() as logs:
                await hasher.verify(WRONG_PASSWORD, hashed_password)

            assert logs == []

        @pytest.mark.parametrize(
            ("hashed_form", "verified_form"),
            [
                pytest.param(DECOMPOSED_PASSWORD, COMPOSED_PASSWORD, id="hashed_decomposed"),
                pytest.param(COMPOSED_PASSWORD, DECOMPOSED_PASSWORD, id="verified_decomposed"),
            ],
        )
        async def test_verify_other_normalization_form_returns_true(
            self, hasher_factory, hashed_form: str, verified_form: str
        ):
            hasher = hasher_factory()

            hashed_password = await hasher.hash(hashed_form)

            assert await hasher.verify(verified_form, hashed_password)

        async def test_verify_original_hash_returns_true_only_for_match(self, hasher_factory):
            hasher = hasher_factory()

            assert await hasher.verify(ORIGINAL_PASSWORD, ORIGINAL_PASSWORD_HASH)
            assert not await hasher.verify(WRONG_PASSWORD, ORIGINAL_PASSWORD_HASH)

    class TestVerifyDummy:
        async def test_verify_dummy_checks_password_against_dummy_hash(
            self, hasher_factory, mocker: MockerFixture
        ):
            backend = mocker.Mock()
            backend.hash.return_value = TEST_PASSWORD_HASH
            hasher = hasher_factory(backend=backend)

            await hasher.verify_dummy(TEST_PASSWORD)

            backend.hash.assert_called_once()
            backend.verify.assert_called_once_with(TEST_PASSWORD_HASH, TEST_PASSWORD)

        async def test_verify_dummy_real_argon2_completes_without_error(self, hasher_factory):
            hasher = hasher_factory()

            await hasher.verify_dummy(TEST_PASSWORD)

    class TestNeedsRehash:
        async def test_needs_rehash_fresh_hash_returns_false(self, hasher_factory):
            hasher = hasher_factory()

            hashed_password = await hasher.hash(TEST_PASSWORD)

            assert hasher.needs_rehash(hashed_password) is False

        async def test_needs_rehash_outdated_hash_returns_true(self, hasher_factory):
            hasher = hasher_factory()
            outdated_hashed_password = PasswordHasher.from_parameters(OUTDATED_PARAMETERS).hash(
                TEST_PASSWORD
            )

            assert hasher.needs_rehash(outdated_hashed_password) is True

        def test_needs_rehash_library_default_hash_returns_false(self, hasher_factory):
            hasher = hasher_factory()

            assert hasher.needs_rehash(LIBRARY_DEFAULT_PASSWORD_HASH) is False

        def test_needs_rehash_original_hash_returns_false(self, hasher_factory):
            hasher = hasher_factory()

            assert hasher.needs_rehash(ORIGINAL_PASSWORD_HASH) is False

        def test_needs_rehash_custom_time_cost_default_hash_returns_true(self, hasher_factory):
            hasher = hasher_factory(time_cost=CUSTOM_TIME_COST)

            assert hasher.needs_rehash(ORIGINAL_PASSWORD_HASH) is True

    class TestRun:
        async def test_run_argon2_error_releases_hash_slot(
            self, hasher_factory, mocker: MockerFixture
        ):
            backend = mocker.Mock()
            error = RuntimeError("Backend failed")
            hasher = hasher_factory(backend=backend)
            backend.hash.side_effect = error

            with pytest.raises(RuntimeError) as exc_info:
                await hasher.hash(TEST_PASSWORD)

            assert exc_info.value is error
            # The hasher has a single slot, so the next hash runs only if the failed one
            # released it
            backend.hash.side_effect = None
            backend.hash.return_value = TEST_PASSWORD_HASH
            assert await hasher.hash(TEST_PASSWORD) == TEST_PASSWORD_HASH

        @pytest.mark.parametrize("operation", ["hash", "verify_dummy"])
        async def test_run_all_hash_slots_taken_raises_auth_service_busy(
            self, hasher_factory, operation
        ):
            concurrency = 2
            max_queue = 2
            capacity = concurrency + max_queue
            backend = BlockingPasswordBackend(concurrency)
            hasher = hasher_factory(concurrency=concurrency, max_queue=max_queue, backend=backend)
            tasks = [asyncio.create_task(hasher.hash(TEST_PASSWORD)) for _ in range(concurrency)]
            try:
                await wait_for_workers(backend)
                tasks.extend(
                    asyncio.create_task(hasher.verify(TEST_PASSWORD, TEST_PASSWORD_HASH))
                    for _ in range(max_queue)
                )
                await asyncio.sleep(0)

                with pytest.raises(AuthServiceBusy) as exc_info:
                    await getattr(hasher, operation)(TEST_PASSWORD)

                assert exc_info.value.pending_count == capacity
                assert backend.max_active == concurrency
                assert get_ident() not in backend.thread_ids
                assert not backend.release.is_set()
            finally:
                backend.release.set()
                results = await asyncio.gather(*tasks)

            assert results == [TEST_PASSWORD_HASH] * concurrency + [True] * max_queue

        async def test_run_cancelled_running_hash_keeps_slot_until_finished(self, hasher_factory):
            concurrency = 2
            max_queue = 1
            capacity = concurrency + max_queue
            backend = BlockingPasswordBackend(concurrency)
            hasher = hasher_factory(concurrency=concurrency, max_queue=max_queue, backend=backend)
            tasks = [asyncio.create_task(hasher.hash(TEST_PASSWORD)) for _ in range(concurrency)]
            try:
                await wait_for_workers(backend)
                for task in tasks:
                    task.cancel()
                for task in tasks:
                    with pytest.raises(asyncio.CancelledError):
                        await task

                replacement = asyncio.create_task(hasher.hash(TEST_PASSWORD))
                tasks.append(replacement)
                await asyncio.sleep(0)
                with pytest.raises(AuthServiceBusy) as exc_info:
                    await hasher.hash(TEST_PASSWORD)
                assert exc_info.value.pending_count == capacity
                assert len(backend.passwords) == concurrency
            finally:
                backend.release.set()
                await asyncio.gather(*tasks, return_exceptions=True)

            assert backend.max_active == concurrency
            assert await hasher.hash(TEST_PASSWORD) == TEST_PASSWORD_HASH

        async def test_run_cancelled_waiting_request_releases_hash_slot(self, hasher_factory):
            concurrency = 1
            max_queue = 1
            cancelled_password = "cancelled-password"
            replacement_password = "replacement-password"
            backend = BlockingPasswordBackend(concurrency)
            hasher = hasher_factory(concurrency=concurrency, max_queue=max_queue, backend=backend)
            running = asyncio.create_task(hasher.hash(TEST_PASSWORD))
            replacement = None
            queued = hasher.hash(cancelled_password)
            try:
                await wait_for_workers(backend)
                # Drive cancellation without yielding to wrap_future's scheduled callbacks.
                queued.send(None)
                with pytest.raises(asyncio.CancelledError):
                    queued.throw(asyncio.CancelledError())

                assert hasher._running_count == concurrency
                assert not hasher._waiting
                replacement = asyncio.create_task(hasher.hash(replacement_password))
                await asyncio.sleep(0)
                assert not replacement.done()
            finally:
                queued.close()
                backend.release.set()
                await running
                if replacement is not None:
                    assert await replacement == TEST_PASSWORD_HASH

            assert backend.passwords == [TEST_PASSWORD, replacement_password]
            assert backend.max_active == concurrency

        # A coroutine still waiting when its event loop is torn down is closed, not cancelled
        async def test_run_closed_waiting_request_releases_hash_slot(self, hasher_factory):
            concurrency = 1
            max_queue = 1
            closed_password = "closed-password"
            replacement_password = "replacement-password"
            backend = BlockingPasswordBackend(concurrency)
            hasher = hasher_factory(concurrency=concurrency, max_queue=max_queue, backend=backend)
            running = asyncio.create_task(hasher.hash(TEST_PASSWORD))
            replacement = None
            queued = hasher.hash(closed_password)
            try:
                await wait_for_workers(backend)
                queued.send(None)
                queued.close()

                assert hasher._running_count == concurrency
                assert not hasher._waiting
                replacement = asyncio.create_task(hasher.hash(replacement_password))
                await asyncio.sleep(0)
                assert not replacement.done()
            finally:
                backend.release.set()
                await running
                if replacement is not None:
                    assert await replacement == TEST_PASSWORD_HASH

            assert backend.passwords == [TEST_PASSWORD, replacement_password]
            assert backend.max_active == concurrency

        async def test_run_completed_future_releases_hash_slot_without_deadlock(
            self, hasher_factory, mocker: MockerFixture
        ):
            hasher = hasher_factory()

            class CompletedFuture(Future):
                def add_done_callback(self, callback):
                    # Fail immediately instead of hanging the test if registration holds the lock.
                    assert not hasher._lock.locked()
                    super().add_done_callback(callback)

            completed = CompletedFuture()
            completed.set_result(TEST_PASSWORD_HASH)
            mocker.patch.object(hasher._executor, "submit", return_value=completed)

            assert await hasher.hash(TEST_PASSWORD) == TEST_PASSWORD_HASH
            assert hasher._running_count == 0
            assert await hasher.hash(TEST_PASSWORD) == TEST_PASSWORD_HASH

        async def test_run_pool_rejected_task_releases_hash_slot(self, hasher_factory, mocker):
            hasher = hasher_factory()
            submit_error = RuntimeError("Submission failed")
            mocked_submit = mocker.patch.object(
                hasher._executor, "submit", side_effect=submit_error
            )

            with pytest.raises(RuntimeError) as exc_info:
                await hasher.hash(TEST_PASSWORD)

            assert exc_info.value is submit_error
            assert hasher._running_count == 0
            mocker.stop(mocked_submit)
            assert await hasher.verify(TEST_PASSWORD, await hasher.hash(TEST_PASSWORD))

        async def test_run_pool_shutdown_releases_hash_slot(self, hasher_factory):
            hasher = hasher_factory()
            hasher.shutdown()

            for _ in range(2):
                with pytest.raises(RuntimeError, match=f"^{SHUT_DOWN_MESSAGE}$"):
                    await hasher.hash(TEST_PASSWORD)
                assert hasher._running_count == 0

        async def test_run_waiting_requests_start_oldest_first(self, hasher_factory):
            concurrency = 1
            waiting_passwords = ["first-waiting", "second-waiting", "third-waiting"]
            backend = BlockingPasswordBackend(concurrency)
            hasher = hasher_factory(
                concurrency=concurrency, max_queue=len(waiting_passwords), backend=backend
            )
            tasks = [asyncio.create_task(hasher.hash(TEST_PASSWORD))]
            try:
                await wait_for_workers(backend)
                for password in waiting_passwords:
                    tasks.append(asyncio.create_task(hasher.hash(password)))
                    await asyncio.sleep(0)
            finally:
                backend.release.set()
                await asyncio.gather(*tasks)

            assert backend.passwords == [TEST_PASSWORD, *waiting_passwords]

        async def test_run_waiting_requests_stay_out_of_pool(
            self, hasher_factory, mocker: MockerFixture
        ):
            concurrency = 2
            max_queue = 3
            backend = BlockingPasswordBackend(concurrency)
            hasher = hasher_factory(concurrency=concurrency, max_queue=max_queue, backend=backend)
            submit = mocker.spy(hasher._executor, "submit")
            tasks = [
                asyncio.create_task(hasher.hash(TEST_PASSWORD))
                for _ in range(concurrency + max_queue)
            ]
            try:
                await wait_for_workers(backend)
                await asyncio.sleep(0)

                assert submit.call_count == concurrency
                assert len(hasher._waiting) == max_queue
            finally:
                backend.release.set()
                results = await asyncio.gather(*tasks)

            assert results == [TEST_PASSWORD_HASH] * (concurrency + max_queue)
            assert submit.call_count == concurrency + max_queue

        # A client that drops its logins while they wait: the pool must not fill up with them
        async def test_run_dropped_waiting_requests_never_reach_pool(
            self, hasher_factory, mocker: MockerFixture
        ):
            concurrency = 1
            max_queue = 3
            backend = BlockingPasswordBackend(concurrency)
            hasher = hasher_factory(concurrency=concurrency, max_queue=max_queue, backend=backend)
            submit = mocker.spy(hasher._executor, "submit")
            running = asyncio.create_task(hasher.hash(TEST_PASSWORD))
            try:
                await wait_for_workers(backend)
                for _ in range(DROPPED_WAVES):
                    dropped = [
                        asyncio.create_task(hasher.hash(DROPPED_PASSWORD)) for _ in range(max_queue)
                    ]
                    await asyncio.sleep(0)
                    for task in dropped:
                        task.cancel()
                    outcomes = await asyncio.gather(*dropped, return_exceptions=True)

                    assert all(isinstance(o, asyncio.CancelledError) for o in outcomes)
                    assert not hasher._waiting
                assert submit.call_count == concurrency
            finally:
                backend.release.set()
                await running

            assert DROPPED_PASSWORD not in backend.passwords
            assert hasher._running_count == 0

        async def test_run_task_cancelled_before_start_skips_argon2(
            self, hasher_factory, mocker: MockerFixture
        ):
            hasher = hasher_factory()
            operation = mocker.Mock(return_value=TEST_PASSWORD_HASH)
            # As if the slot had passed to a task whose caller cancelled it on the way
            hasher._running_count = 1
            task = _HashTask(operation)
            task.future.cancel()

            hasher._start(task)

            operation.assert_not_called()
            assert hasher._running_count == 0

        async def test_run_failed_hash_starts_next_waiting_request(self, hasher_factory):
            concurrency = 1
            backend = FailingPasswordBackend(concurrency, FAILING_PASSWORD)
            hasher = hasher_factory(concurrency=concurrency, max_queue=1, backend=backend)
            failing = asyncio.create_task(hasher.hash(FAILING_PASSWORD))
            await wait_for_workers(backend)
            waiting = asyncio.create_task(hasher.hash(WAITING_PASSWORD))
            await asyncio.sleep(0)

            backend.release.set()

            with pytest.raises(RuntimeError, match="^Backend failed$"):
                await failing
            assert await asyncio.wait_for(waiting, WORKER_TIMEOUT_SECONDS) == TEST_PASSWORD_HASH

        async def test_run_random_drops_leave_no_slot_taken(self, hasher_factory):
            rng = random.Random(STRESS_SEED)
            hasher = hasher_factory(
                concurrency=STRESS_CONCURRENCY,
                max_queue=STRESS_CALLS,
                backend=SleepingPasswordBackend(STRESS_HASH_SECONDS),
            )

            async def call() -> str | None:
                task = asyncio.create_task(hasher.hash(TEST_PASSWORD))
                if rng.random() < STRESS_DROP_SHARE:
                    await asyncio.sleep(rng.choice(STRESS_DROP_DELAYS_SECONDS))
                    task.cancel()
                try:
                    return await task
                except asyncio.CancelledError:
                    return None

            results = await asyncio.wait_for(
                asyncio.gather(*(call() for _ in range(STRESS_CALLS))), STRESS_TIMEOUT_SECONDS
            )

            assert set(results) <= {TEST_PASSWORD_HASH, None}
            assert hasher._running_count == 0
            assert not hasher._waiting
            assert await hasher.hash(TEST_PASSWORD) == TEST_PASSWORD_HASH

        def test_run_two_event_loops_share_one_hasher(self, hasher_factory):
            hasher = hasher_factory(
                max_queue=2 * CALLS_PER_EVENT_LOOP,
                backend=SleepingPasswordBackend(STRESS_HASH_SECONDS),
            )

            async def hash_several() -> list[str]:
                return await asyncio.gather(
                    *(hasher.hash(TEST_PASSWORD) for _ in range(CALLS_PER_EVENT_LOOP))
                )

            # Each thread runs an event loop of its own, as a second application or a test would
            with ThreadPoolExecutor(max_workers=2) as threads:
                loops = [threads.submit(asyncio.run, hash_several()) for _ in range(2)]
                results = [loop.result(WORKER_TIMEOUT_SECONDS) for loop in loops]

            assert results == [[TEST_PASSWORD_HASH] * CALLS_PER_EVENT_LOOP] * 2

    class TestShutdown:
        async def test_shutdown_fails_waiting_request_and_finishes_running_one(
            self, hasher_factory
        ):
            concurrency = 1
            backend = BlockingPasswordBackend(concurrency)
            hasher = hasher_factory(concurrency=concurrency, max_queue=1, backend=backend)
            running = asyncio.create_task(hasher.hash(TEST_PASSWORD))
            await wait_for_workers(backend)
            waiting = asyncio.create_task(hasher.hash(WAITING_PASSWORD))
            await asyncio.sleep(0)

            shutting_down = asyncio.create_task(asyncio.to_thread(hasher.shutdown))

            with pytest.raises(RuntimeError, match=f"^{SHUT_DOWN_MESSAGE}$"):
                await asyncio.wait_for(waiting, WORKER_TIMEOUT_SECONDS)
            # Turned down at once, not queued behind the running hash
            with pytest.raises(RuntimeError, match=f"^{SHUT_DOWN_MESSAGE}$"):
                await asyncio.wait_for(hasher.hash(TEST_PASSWORD), WORKER_TIMEOUT_SECONDS)
            backend.release.set()
            await shutting_down

            assert await running == TEST_PASSWORD_HASH
            assert backend.passwords == [TEST_PASSWORD]
            # The failed request left nothing behind for the finished hash to pass its slot to
            assert hasher._running_count == 0
            assert not hasher._waiting
