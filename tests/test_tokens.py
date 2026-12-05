import base64
import dataclasses
import hashlib
import hmac
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import jwt
import pytest

from sessionwarden.config import AuthConfig
from sessionwarden.errors import InvalidToken
from sessionwarden.tokens import (
    MAX_ACCESS_TOKEN_LENGTH,
    MAX_REFRESH_TOKEN_LENGTH,
    ParsedRefreshToken,
    TokenCodec,
    hash_refresh_secret,
    parse_refresh_token,
)
from tests.jwt_helpers import (
    ISSUER_AUDIENCE_DEFECTS,
    UNSECURED_ALGORITHM,
    ClaimsBreaker,
    assemble_test_jwt,
    encode_test_jwt,
    read_jwt_claims,
    read_jwt_header,
    replace_claim,
    sign_jwt,
    without_claim,
)

TEST_CONFIG = AuthConfig(
    secret_key="test-secret-key-that-is-long-enough-for-tokens",
    refresh_hmac_key="test-refresh-hmac-key-that-is-long-enough-for-tokens",
    refresh_secret_key="test-refresh-secret-key-that-is-long-enough-for-tokens",
    email_fingerprint_key="test-email-fingerprint-key-that-is-long-enough-for-tokens",
    issuer="test-issuer",
    audience="test-audience",
)

USER_ID = "1"
INITIAL_GENERATION = 0
OTHER_GENERATION = INITIAL_GENERATION + 1

# Any secret will do for tests that sign or parse a token; the derived one is tested apart
REFRESH_SECRET = "test-refresh-secret"
REFRESH_SIGNATURE_HEX_LENGTH = 64
SHA256_HEX_LENGTH = 64
# Well-formed in length, but no key signs the test token this way
WRONG_REFRESH_SIGNATURE = "0" * REFRESH_SIGNATURE_HEX_LENGTH
NON_ASCII_REFRESH_SIGNATURE = "é" * REFRESH_SIGNATURE_HEX_LENGTH

MALFORMED_REFRESH_TOKENS = [
    pytest.param("", id="empty"),
    pytest.param("no-separator", id="missing_separator"),
    pytest.param(f"{uuid4()}.secret", id="two_parts"),
    pytest.param(f"{uuid4()}.secret.signature.extra", id="four_parts"),
    pytest.param("not-a-uuid.secret.signature", id="invalid_uuid"),
    pytest.param(f"{uuid4()}..signature", id="empty_secret"),
    pytest.param(f"{uuid4()}.secret.", id="empty_signature"),
    pytest.param(".secret.signature", id="empty_uuid"),
    pytest.param(f"{str(uuid4()).upper()}.secret.signature", id="uppercase_uuid"),
    pytest.param(f"{{{uuid4()}}}.secret.signature", id="braced_uuid"),
    pytest.param(f"urn:uuid:{uuid4()}.secret.signature", id="urn_uuid"),
    pytest.param(f"{uuid4().hex}.secret.signature", id="uuid_without_hyphens"),
    pytest.param(f"{uuid4()}.секрет.signature", id="non_ascii_secret"),
    pytest.param(f"{uuid4()}.secret.підпис", id="non_ascii_signature"),
    pytest.param(f"{uuid4()}.\ud800.signature", id="lone_surrogate"),
]

JWT_SEGMENT_COUNT = 3
# The order is part of the format: the same input must give the same token string
SERVER_CLAIMS_IN_ORDER = ["sub", "sid", "exp", "iat", "iss", "aud"]
HALF_A_SECOND_IN_MICROSECONDS = 500_000
HALF_A_SECOND = timedelta(microseconds=HALF_A_SECOND_IN_MICROSECONDS)
# Keeps an issue time safely in the past, whatever the clock reads
# Fixed and long past, so a check against the system clock instead of the given time fails
NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
ISSUED_AT_MARGIN = timedelta(seconds=1)
# Written out rather than imported, so dropping a claim from the library list fails a test
EXPECTED_REQUIRED_CLAIMS = ["sub", "sid", "exp", "iat", "iss", "aud"]
FUTURE_ISSUE_OFFSET = timedelta(hours=1)
NON_STRING_SUBJECT = 1
OTHER_SIGNING_ALGORITHMS = ["HS384", "HS512", UNSECURED_ALGORITHM]
CONFIGURED_OTHER_ALGORITHM = "HS512"
# HS512 needs a key of at least 64 bytes, the size of its hash output
HS512_SECRET_KEY = "test-secret-key-long-enough-for-hs512-which-needs-sixty-four-bytes"

# Malformed tokens; the last two are signed correctly, so only their body can reject them
MALFORMED_TOKENS = [
    pytest.param("", id="empty"),
    pytest.param("not-a-token", id="no_dots"),
    pytest.param("one.two", id="two_segments"),
    pytest.param("a.b.c.d", id="four_segments"),
    pytest.param("!!!.!!!.!!!", id="not_base64"),
    pytest.param(assemble_test_jwt(b"not json", TEST_CONFIG.secret_key), id="body_not_json"),
    pytest.param(assemble_test_jwt(b"[1]", TEST_CONFIG.secret_key), id="body_not_an_object"),
    pytest.param("заголовок.claims.підпис", id="non_ascii"),
    pytest.param("header.\ud800.signature", id="lone_surrogate"),
]

# Made once by the code these functions were extracted from, with the keys, time
# and session below. Tokens and secrets issued before the extraction must keep working, so
# the library must produce and accept exactly these strings.
ORIGINAL_CONFIG = AuthConfig(
    secret_key="vector-secret-key-for-compatibility-tests",
    refresh_hmac_key="vector-refresh-hmac-key-for-compatibility-tests",
    refresh_secret_key="vector-refresh-secret-key-for-compatibility-tests",
    email_fingerprint_key="vector-email-fingerprint-key-for-compatibility-tests",
    issuer="vector-issuer",
    audience="vector-audience",
    # Long enough that the access token never expires while the test exists
    access_token_ttl=timedelta(days=36500),
)
ORIGINAL_ISSUED_AT = datetime(2026, 1, 1, 12, 0, 0, HALF_A_SECOND_IN_MICROSECONDS, tzinfo=UTC)
ORIGINAL_SESSION_ID = UUID("5f3a1c2e-8b7d-4e6f-9a0b-1c2d3e4f5a6b")
ORIGINAL_USER_ID = "42"
ORIGINAL_ACCESS_TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiI0MiIsInNpZCI6IjVmM2ExYzJlLThiN2QtNGU2Zi05YTBiLTFjMmQzZTRmNWE2YiIsImV4cCI6NDky"
    "MDg2ODgwMC41LCJpYXQiOjE3NjcyNjg4MDAuNSwiaXNzIjoidmVjdG9yLWlzc3VlciIsImF1ZCI6InZlY3Rvci1h"
    "dWRpZW5jZSJ9."
    "RLKjem-lFy5c8TD_gkh-eX2tadVuqdE_mO6t0cD3QMU"
)
ORIGINAL_ACCESS_CLAIMS = {
    "sub": ORIGINAL_USER_ID,
    "sid": str(ORIGINAL_SESSION_ID),
    "exp": 4920868800.5,
    "iat": 1767268800.5,
    "iss": "vector-issuer",
    "aud": "vector-audience",
}
ORIGINAL_REFRESH_SECRET = "9lvd60iEGt6aKb9vROyH6sMLcJyPmPRtNgcfu5h-rjg"
ORIGINAL_REFRESH_SIGNATURE = "c2892579d25d272ad471198d9f81b6fe616f2def7f47573d557f5a951268653b"
ORIGINAL_REFRESH_TOKEN = (
    f"{ORIGINAL_SESSION_ID}.{ORIGINAL_REFRESH_SECRET}.{ORIGINAL_REFRESH_SIGNATURE}"
)
ORIGINAL_REFRESH_SECRET_HASH = "9063ece36100cbf5af02f642ea78f15f073f894a5b5c2da175559e9bed581cc4"


def rotate_key(config: AuthConfig, field_name: str) -> AuthConfig:
    # Typed as Any, since the field name is only known at run time
    changes: dict[str, Any] = {field_name: f"{getattr(config, field_name)}-rotated"}

    return dataclasses.replace(config, **changes)


def sign_refresh_message(key: str, session_id: UUID, secret: str) -> str:
    """Refresh signature computed straight from the format, independent of the library code."""
    message = f"refresh-token:{session_id}.{secret}"

    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


def reference_refresh_secret(key: str, session_id: UUID, generation: int) -> str:
    """Derived secret computed straight from the format, independent of the library code."""
    message = f"refresh-secret:{session_id}:{generation}"
    digest = hmac.new(key.encode(), message.encode(), hashlib.sha256).digest()

    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


@pytest.fixture
def codec() -> TokenCodec:
    return TokenCodec(TEST_CONFIG)


@pytest.fixture
def session_id() -> UUID:
    return uuid4()


class TestHashRefreshSecret:
    def test_hash_refresh_secret_returns_sha256_hex(self):
        hashed_secret = hash_refresh_secret(REFRESH_SECRET)

        assert hashed_secret == hash_refresh_secret(REFRESH_SECRET)
        assert hashed_secret != REFRESH_SECRET
        assert len(hashed_secret) == SHA256_HEX_LENGTH

    def test_hash_refresh_secret_original_secret_returns_original_hash(self):
        assert hash_refresh_secret(ORIGINAL_REFRESH_SECRET) == ORIGINAL_REFRESH_SECRET_HASH


def refresh_token_of_length(session_id: UUID, length: int) -> str:
    """A well-formed refresh token of the given length; its signature is not valid."""

    prefix = f"{session_id}."
    suffix = ".signature"

    return prefix + "s" * (length - len(prefix) - len(suffix)) + suffix


class TestParseRefreshToken:
    @pytest.mark.parametrize("token", MALFORMED_REFRESH_TOKENS)
    def test_parse_refresh_token_malformed_token_returns_none(self, token: str):
        assert parse_refresh_token(token) is None

    def test_parse_refresh_token_longest_allowed_token_returns_its_parts(self, session_id: UUID):
        token = refresh_token_of_length(session_id, MAX_REFRESH_TOKEN_LENGTH)

        parsed_token = parse_refresh_token(token)

        assert parsed_token is not None
        assert parsed_token.session_id == session_id

    def test_parse_refresh_token_longer_than_allowed_returns_none(self, session_id: UUID):
        token = refresh_token_of_length(session_id, MAX_REFRESH_TOKEN_LENGTH + 1)

        assert parse_refresh_token(token) is None

    def test_parse_refresh_token_access_token_returns_none(
        self, codec: TokenCodec, session_id: UUID
    ):
        access_token = codec.create_access_token(user_id=USER_ID, session_id=session_id, now=NOW)

        assert parse_refresh_token(access_token) is None

    def test_parse_refresh_token_original_token_returns_its_parts(self):
        assert parse_refresh_token(ORIGINAL_REFRESH_TOKEN) == ParsedRefreshToken(
            ORIGINAL_SESSION_ID, ORIGINAL_REFRESH_SECRET, ORIGINAL_REFRESH_SIGNATURE
        )


class TestTokenCodec:
    class TestCreateAccessToken:
        def test_create_access_token_original_input_returns_original_token(self):
            codec = TokenCodec(ORIGINAL_CONFIG)

            token = codec.create_access_token(
                user_id=ORIGINAL_USER_ID,
                session_id=ORIGINAL_SESSION_ID,
                now=ORIGINAL_ISSUED_AT,
            )

            assert token == ORIGINAL_ACCESS_TOKEN

        def test_create_access_token_contains_user_and_session(
            self, codec: TokenCodec, session_id: UUID
        ):
            token = codec.create_access_token(user_id=USER_ID, session_id=session_id, now=NOW)

            claims = codec.decode_access_token(token, now=NOW)

            assert claims["sub"] == USER_ID
            assert claims["sid"] == str(session_id)

        def test_create_access_token_sets_issued_at_and_expiration(
            self, codec: TokenCodec, session_id: UUID
        ):
            now = NOW

            claims = read_jwt_claims(
                codec.create_access_token(user_id=USER_ID, session_id=session_id, now=now)
            )

            assert claims["iat"] == now.timestamp()
            assert claims["exp"] == (now + TEST_CONFIG.access_token_ttl).timestamp()

        def test_create_access_token_fractional_now_keeps_fractional_time_claims(
            self, codec: TokenCodec, session_id: UUID
        ):
            now = NOW.replace(microsecond=HALF_A_SECOND_IN_MICROSECONDS)

            claims = read_jwt_claims(
                codec.create_access_token(user_id=USER_ID, session_id=session_id, now=now)
            )

            assert not claims["iat"].is_integer()
            assert not claims["exp"].is_integer()

        def test_create_access_token_contains_only_server_claims(
            self, codec: TokenCodec, session_id: UUID
        ):
            token = codec.create_access_token(user_id=USER_ID, session_id=session_id, now=NOW)

            assert list(read_jwt_claims(token)) == SERVER_CLAIMS_IN_ORDER

        def test_create_access_token_sets_configured_issuer_and_audience(
            self, codec: TokenCodec, session_id: UUID
        ):
            claims = read_jwt_claims(
                codec.create_access_token(user_id=USER_ID, session_id=session_id, now=NOW)
            )

            assert claims["iss"] == TEST_CONFIG.issuer
            assert claims["aud"] == TEST_CONFIG.audience

        def test_create_access_token_returns_standard_signed_jwt(
            self, codec: TokenCodec, session_id: UUID
        ):
            token = codec.create_access_token(user_id=USER_ID, session_id=session_id, now=NOW)

            assert len(token.split(".")) == JWT_SEGMENT_COUNT
            assert read_jwt_header(token)["alg"] == TEST_CONFIG.jwt_algorithm
            signing_input, _, signature = token.rpartition(".")
            assert signature == sign_jwt(
                signing_input, TEST_CONFIG.secret_key, algorithm=TEST_CONFIG.jwt_algorithm
            )

        def test_create_access_token_configured_algorithm_sets_algorithm_header(
            self, session_id: UUID
        ):
            config = dataclasses.replace(
                TEST_CONFIG, jwt_algorithm=CONFIGURED_OTHER_ALGORITHM, secret_key=HS512_SECRET_KEY
            )
            codec = TokenCodec(config)

            token = codec.create_access_token(user_id=USER_ID, session_id=session_id, now=NOW)

            assert read_jwt_header(token)["alg"] == CONFIGURED_OTHER_ALGORITHM
            assert codec.decode_access_token(token, now=NOW)["sub"] == USER_ID

    class TestDecodeAccessToken:
        # Valid in every claim, so a test that breaks exactly one of them tests exactly that one
        @pytest.fixture
        def valid_claims(self, session_id: UUID) -> dict:
            expires_at = NOW + TEST_CONFIG.access_token_ttl

            return {
                "sub": USER_ID,
                "sid": str(session_id),
                "exp": expires_at.timestamp(),
                "iat": NOW.timestamp(),
                "iss": TEST_CONFIG.issuer,
                "aud": TEST_CONFIG.audience,
            }

        def test_decode_access_token_original_token_returns_original_claims(self):
            codec = TokenCodec(ORIGINAL_CONFIG)

            assert (
                codec.decode_access_token(ORIGINAL_ACCESS_TOKEN, now=ORIGINAL_ISSUED_AT)
                == ORIGINAL_ACCESS_CLAIMS
            )

        def test_decode_access_token_valid_claims_returns_payload(
            self, codec: TokenCodec, valid_claims: dict
        ):
            token = encode_test_jwt(valid_claims, TEST_CONFIG.secret_key)

            assert codec.decode_access_token(token, now=NOW) == valid_claims

        def test_decode_access_token_foreign_signature_raises_invalid_token(
            self, codec: TokenCodec, valid_claims: dict
        ):
            foreign_token = encode_test_jwt(valid_claims, f"{TEST_CONFIG.secret_key}-foreign")
            assert read_jwt_claims(foreign_token)["sub"] == USER_ID

            with pytest.raises(InvalidToken):
                codec.decode_access_token(foreign_token, now=NOW)

        @pytest.mark.parametrize("claim", EXPECTED_REQUIRED_CLAIMS)
        def test_decode_access_token_missing_claim_raises_invalid_token(
            self, codec: TokenCodec, valid_claims: dict, claim: str
        ):
            token = encode_test_jwt(without_claim(valid_claims, claim), TEST_CONFIG.secret_key)

            with pytest.raises(InvalidToken):
                codec.decode_access_token(token, now=NOW)

        @pytest.mark.parametrize(
            ("expires_in", "is_valid"),
            [
                pytest.param(ISSUED_AT_MARGIN, True, id="one_second_left"),
                pytest.param(timedelta(0), False, id="expiring_now"),
                # Cut to whole seconds, as PyJWT does: half a second left counts as none
                pytest.param(HALF_A_SECOND, False, id="half_a_second_left"),
            ],
        )
        def test_decode_access_token_expiry_boundary_checked_against_given_time(
            self, codec: TokenCodec, valid_claims: dict, expires_in: timedelta, is_valid: bool
        ):
            claims = {**valid_claims, "exp": (NOW + expires_in).timestamp()}
            token = encode_test_jwt(claims, TEST_CONFIG.secret_key)

            if is_valid:
                assert codec.decode_access_token(token, now=NOW) == claims
            else:
                with pytest.raises(InvalidToken):
                    codec.decode_access_token(token, now=NOW)

        def test_decode_access_token_issued_one_second_later_raises_invalid_token(
            self, codec: TokenCodec, valid_claims: dict
        ):
            claims = {**valid_claims, "iat": (NOW + ISSUED_AT_MARGIN).timestamp()}
            token = encode_test_jwt(claims, TEST_CONFIG.secret_key)

            with pytest.raises(InvalidToken):
                codec.decode_access_token(token, now=NOW)

        @pytest.mark.parametrize(
            ("not_before", "is_valid"),
            [
                pytest.param(timedelta(0), True, id="valid_from_now"),
                pytest.param(ISSUED_AT_MARGIN, False, id="valid_from_one_second_later"),
            ],
        )
        def test_decode_access_token_not_before_checked_against_given_time(
            self, codec: TokenCodec, valid_claims: dict, not_before: timedelta, is_valid: bool
        ):
            claims = {**valid_claims, "nbf": (NOW + not_before).timestamp()}
            token = encode_test_jwt(claims, TEST_CONFIG.secret_key)

            if is_valid:
                assert codec.decode_access_token(token, now=NOW) == claims
            else:
                with pytest.raises(InvalidToken):
                    codec.decode_access_token(token, now=NOW)

        @pytest.mark.parametrize("claim", ["exp", "iat", "nbf"])
        @pytest.mark.parametrize(
            "value",
            [pytest.param("soon", id="text"), pytest.param([1], id="list")],
        )
        def test_decode_access_token_non_numeric_time_claim_raises_invalid_token(
            self, codec: TokenCodec, valid_claims: dict, claim: str, value: object
        ):
            token = encode_test_jwt(
                replace_claim(valid_claims, claim, value), TEST_CONFIG.secret_key
            )

            with pytest.raises(InvalidToken):
                codec.decode_access_token(token, now=NOW)

        def test_decode_access_token_fractional_time_claims_returns_payload(
            self, codec: TokenCodec, valid_claims: dict
        ):
            issued_at = NOW.replace(microsecond=HALF_A_SECOND_IN_MICROSECONDS) - ISSUED_AT_MARGIN
            expires_at = issued_at + TEST_CONFIG.access_token_ttl
            claims = {**valid_claims, "iat": issued_at.timestamp(), "exp": expires_at.timestamp()}
            assert not claims["iat"].is_integer()
            assert not claims["exp"].is_integer()

            token = encode_test_jwt(claims, TEST_CONFIG.secret_key)

            assert codec.decode_access_token(token, now=NOW) == claims

        def test_decode_access_token_future_iat_raises_invalid_token(
            self, codec: TokenCodec, valid_claims: dict
        ):
            issued_at = NOW + FUTURE_ISSUE_OFFSET
            expires_at = issued_at + TEST_CONFIG.access_token_ttl
            claims = {**valid_claims, "iat": issued_at.timestamp(), "exp": expires_at.timestamp()}

            token = encode_test_jwt(claims, TEST_CONFIG.secret_key)

            with pytest.raises(InvalidToken):
                codec.decode_access_token(token, now=NOW)

        def test_decode_access_token_non_string_subject_raises_invalid_token(
            self, codec: TokenCodec, valid_claims: dict
        ):
            token = encode_test_jwt(
                replace_claim(valid_claims, "sub", NON_STRING_SUBJECT), TEST_CONFIG.secret_key
            )

            with pytest.raises(InvalidToken):
                codec.decode_access_token(token, now=NOW)

        @pytest.mark.parametrize(
            "break_claims", ISSUER_AUDIENCE_DEFECTS.values(), ids=ISSUER_AUDIENCE_DEFECTS.keys()
        )
        def test_decode_access_token_invalid_issuer_or_audience_raises_invalid_token(
            self, codec: TokenCodec, valid_claims: dict, break_claims: ClaimsBreaker
        ):
            token = encode_test_jwt(break_claims(valid_claims), TEST_CONFIG.secret_key)

            with pytest.raises(InvalidToken):
                codec.decode_access_token(token, now=NOW)

        @pytest.mark.parametrize("algorithm", OTHER_SIGNING_ALGORITHMS)
        def test_decode_access_token_other_algorithm_raises_invalid_token(
            self, codec: TokenCodec, valid_claims: dict, algorithm: str
        ):
            token = encode_test_jwt(valid_claims, TEST_CONFIG.secret_key, algorithm=algorithm)
            assert read_jwt_header(token)["alg"] == algorithm

            with pytest.raises(InvalidToken):
                codec.decode_access_token(token, now=NOW)

        @pytest.mark.parametrize("token", MALFORMED_TOKENS)
        def test_decode_access_token_malformed_token_raises_invalid_token(
            self, codec: TokenCodec, token: str
        ):
            with pytest.raises(InvalidToken):
                codec.decode_access_token(token, now=NOW)

        @pytest.mark.parametrize(
            ("length", "expected_decoded"),
            [
                pytest.param(MAX_ACCESS_TOKEN_LENGTH, True, id="at_limit"),
                pytest.param(MAX_ACCESS_TOKEN_LENGTH + 1, False, id="past_limit"),
            ],
        )
        def test_decode_access_token_long_token_reaches_pyjwt_only_within_limit(
            self,
            codec: TokenCodec,
            monkeypatch: pytest.MonkeyPatch,
            length: int,
            expected_decoded: bool,
        ):
            decoded: list[str] = []

            def record_decode(token: str, *args: object, **kwargs: object) -> dict[str, Any]:
                decoded.append(token)
                raise jwt.DecodeError("not a token")

            monkeypatch.setattr(jwt, "decode", record_decode)

            with pytest.raises(InvalidToken):
                codec.decode_access_token("t" * length, now=NOW)

            assert bool(decoded) is expected_decoded

        def test_decode_access_token_expired_raises_invalid_token(
            self, codec: TokenCodec, session_id: UUID
        ):
            issued_long_ago = NOW - TEST_CONFIG.access_token_ttl - ISSUED_AT_MARGIN
            expired_token = codec.create_access_token(
                user_id=USER_ID, session_id=session_id, now=issued_long_ago
            )

            with pytest.raises(InvalidToken):
                codec.decode_access_token(expired_token, now=NOW)

        def test_decode_access_token_refresh_token_raises_invalid_token(
            self, codec: TokenCodec, session_id: UUID
        ):
            refresh_token = codec.create_refresh_token(session_id, REFRESH_SECRET)

            with pytest.raises(InvalidToken):
                codec.decode_access_token(refresh_token, now=NOW)

        def test_decode_access_token_rotated_secret_key_raises_invalid_token(
            self, codec: TokenCodec, session_id: UUID
        ):
            token = codec.create_access_token(user_id=USER_ID, session_id=session_id, now=NOW)

            with pytest.raises(InvalidToken):
                TokenCodec(rotate_key(TEST_CONFIG, "secret_key")).decode_access_token(
                    token, now=NOW
                )

        @pytest.mark.parametrize(
            "field_name", ["refresh_hmac_key", "refresh_secret_key", "email_fingerprint_key"]
        )
        def test_decode_access_token_rotated_other_key_returns_payload(
            self, valid_claims: dict, field_name: str
        ):
            token = encode_test_jwt(valid_claims, TEST_CONFIG.secret_key)
            rotated_codec = TokenCodec(rotate_key(TEST_CONFIG, field_name))

            assert rotated_codec.decode_access_token(token, now=NOW) == valid_claims

    class TestDeriveRefreshSecret:
        def test_derive_refresh_secret_original_session_returns_original_secret(self):
            codec = TokenCodec(ORIGINAL_CONFIG)

            secret = codec.derive_refresh_secret(ORIGINAL_SESSION_ID, INITIAL_GENERATION)

            assert secret == ORIGINAL_REFRESH_SECRET

        def test_derive_refresh_secret_returns_prefixed_hmac(
            self, codec: TokenCodec, session_id: UUID
        ):
            expected_secret = reference_refresh_secret(
                TEST_CONFIG.refresh_secret_key, session_id, INITIAL_GENERATION
            )

            assert codec.derive_refresh_secret(session_id, INITIAL_GENERATION) == expected_secret

        def test_derive_refresh_secret_same_input_returns_same_secret(
            self, codec: TokenCodec, session_id: UUID
        ):
            assert codec.derive_refresh_secret(session_id, OTHER_GENERATION) == (
                codec.derive_refresh_secret(session_id, OTHER_GENERATION)
            )

        def test_derive_refresh_secret_other_session_returns_different_secret(
            self, codec: TokenCodec, session_id: UUID
        ):
            other_session_id = uuid4()

            assert codec.derive_refresh_secret(session_id, INITIAL_GENERATION) != (
                codec.derive_refresh_secret(other_session_id, INITIAL_GENERATION)
            )

        def test_derive_refresh_secret_other_generation_returns_different_secret(
            self, codec: TokenCodec, session_id: UUID
        ):
            assert codec.derive_refresh_secret(session_id, INITIAL_GENERATION) != (
                codec.derive_refresh_secret(session_id, OTHER_GENERATION)
            )

        def test_derive_refresh_secret_rotated_key_returns_different_secret(
            self, codec: TokenCodec, session_id: UUID
        ):
            rotated_codec = TokenCodec(rotate_key(TEST_CONFIG, "refresh_secret_key"))

            assert rotated_codec.derive_refresh_secret(session_id, INITIAL_GENERATION) != (
                codec.derive_refresh_secret(session_id, INITIAL_GENERATION)
            )

        @pytest.mark.parametrize(
            "field_name", ["secret_key", "refresh_hmac_key", "email_fingerprint_key"]
        )
        def test_derive_refresh_secret_rotated_other_key_returns_same_secret(
            self, codec: TokenCodec, session_id: UUID, field_name: str
        ):
            rotated_codec = TokenCodec(rotate_key(TEST_CONFIG, field_name))

            assert rotated_codec.derive_refresh_secret(session_id, INITIAL_GENERATION) == (
                codec.derive_refresh_secret(session_id, INITIAL_GENERATION)
            )

        def test_derive_refresh_secret_returns_token_safe_secret(
            self, codec: TokenCodec, session_id: UUID
        ):
            secret = codec.derive_refresh_secret(session_id, INITIAL_GENERATION)
            assert "." not in secret
            assert "=" not in secret

            parsed_token = parse_refresh_token(codec.create_refresh_token(session_id, secret))

            assert parsed_token is not None
            assert parsed_token.secret == secret

    class TestCreateRefreshToken:
        def test_create_refresh_token_original_session_returns_original_token(self):
            codec = TokenCodec(ORIGINAL_CONFIG)

            token = codec.create_refresh_token(ORIGINAL_SESSION_ID, ORIGINAL_REFRESH_SECRET)

            assert token == ORIGINAL_REFRESH_TOKEN

        def test_create_refresh_token_returns_parsable_token(
            self, codec: TokenCodec, session_id: UUID
        ):
            token = codec.create_refresh_token(session_id, REFRESH_SECRET)

            parsed_token = parse_refresh_token(token)
            assert parsed_token is not None
            parsed_session_id, parsed_secret, signature = parsed_token
            assert parsed_session_id == session_id
            assert parsed_secret == REFRESH_SECRET
            assert len(signature) == REFRESH_SIGNATURE_HEX_LENGTH
            assert codec.verify_refresh_token_signature(parsed_session_id, parsed_secret, signature)

    class TestVerifyRefreshTokenSignature:
        def test_verify_refresh_token_signature_refresh_key_signature_returns_true(
            self, codec: TokenCodec, session_id: UUID
        ):
            signature = sign_refresh_message(
                TEST_CONFIG.refresh_hmac_key, session_id, REFRESH_SECRET
            )

            assert codec.verify_refresh_token_signature(session_id, REFRESH_SECRET, signature)
            assert codec.create_refresh_token(session_id, REFRESH_SECRET) == (
                f"{session_id}.{REFRESH_SECRET}.{signature}"
            )

        def test_verify_refresh_token_signature_changed_secret_returns_false(
            self, codec: TokenCodec, session_id: UUID
        ):
            parsed_token = parse_refresh_token(
                codec.create_refresh_token(session_id, REFRESH_SECRET)
            )
            assert parsed_token is not None
            replacement_character = "A" if REFRESH_SECRET[0] != "A" else "B"
            changed_secret = replacement_character + REFRESH_SECRET[1:]

            assert not codec.verify_refresh_token_signature(
                session_id, changed_secret, parsed_token.signature
            )

        def test_verify_refresh_token_signature_other_session_id_returns_false(
            self, codec: TokenCodec, session_id: UUID
        ):
            other_session_id = uuid4()
            parsed_token = parse_refresh_token(
                codec.create_refresh_token(session_id, REFRESH_SECRET)
            )
            assert parsed_token is not None

            assert not codec.verify_refresh_token_signature(
                other_session_id, REFRESH_SECRET, parsed_token.signature
            )

        @pytest.mark.parametrize(
            "changed_signature",
            [
                pytest.param(WRONG_REFRESH_SIGNATURE, id="wrong"),
                pytest.param(NON_ASCII_REFRESH_SIGNATURE, id="non_ascii"),
            ],
        )
        def test_verify_refresh_token_signature_changed_signature_returns_false(
            self, codec: TokenCodec, session_id: UUID, changed_signature: str
        ):
            assert not codec.verify_refresh_token_signature(
                session_id, REFRESH_SECRET, changed_signature
            )

        def test_verify_refresh_token_signature_signature_without_prefix_returns_false(
            self, codec: TokenCodec, session_id: UUID
        ):
            message_without_prefix = f"{session_id}.{REFRESH_SECRET}"
            signature = hmac.new(
                TEST_CONFIG.refresh_hmac_key.encode(),
                message_without_prefix.encode(),
                hashlib.sha256,
            ).hexdigest()

            assert not codec.verify_refresh_token_signature(session_id, REFRESH_SECRET, signature)

        def test_verify_refresh_token_signature_secret_key_signature_returns_false(
            self, codec: TokenCodec, session_id: UUID
        ):
            signature = sign_refresh_message(TEST_CONFIG.secret_key, session_id, REFRESH_SECRET)

            assert not codec.verify_refresh_token_signature(session_id, REFRESH_SECRET, signature)

        def test_verify_refresh_token_signature_rotated_refresh_key_returns_false(
            self, session_id: UUID
        ):
            signature = sign_refresh_message(
                TEST_CONFIG.refresh_hmac_key, session_id, REFRESH_SECRET
            )
            rotated_codec = TokenCodec(rotate_key(TEST_CONFIG, "refresh_hmac_key"))

            assert not rotated_codec.verify_refresh_token_signature(
                session_id, REFRESH_SECRET, signature
            )

        @pytest.mark.parametrize(
            "field_name", ["secret_key", "refresh_secret_key", "email_fingerprint_key"]
        )
        def test_verify_refresh_token_signature_rotated_other_key_returns_true(
            self, session_id: UUID, field_name: str
        ):
            signature = sign_refresh_message(
                TEST_CONFIG.refresh_hmac_key, session_id, REFRESH_SECRET
            )
            rotated_codec = TokenCodec(rotate_key(TEST_CONFIG, field_name))

            assert rotated_codec.verify_refresh_token_signature(
                session_id, REFRESH_SECRET, signature
            )

        def test_verify_refresh_token_signature_original_token_returns_true(self):
            codec = TokenCodec(ORIGINAL_CONFIG)

            assert codec.verify_refresh_token_signature(
                ORIGINAL_SESSION_ID, ORIGINAL_REFRESH_SECRET, ORIGINAL_REFRESH_SIGNATURE
            )
