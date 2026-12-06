import dataclasses
import re
from datetime import timedelta
from itertools import combinations

import pytest

from sessionwarden.config import (
    FORBIDDEN_SECRETS,
    MAX_REFRESH_REUSE_GRACE,
    MIN_ACCESS_TOKEN_TTL,
    MIN_PASSWORD_LENGTH_FLOOR,
    MIN_SECRET_LENGTH,
    MIN_SESSION_IDLE_TTL,
    AuthConfig,
)
from sessionwarden.passwords import MAX_PASSWORD_LENGTH

SECRET_KEY = "test-secret-key-that-is-long-enough-for-config"
REFRESH_HMAC_KEY = "test-refresh-hmac-key-that-is-long-enough-for-config"
REFRESH_SECRET_KEY = "test-refresh-secret-key-that-is-long-enough-for-config"
EMAIL_FINGERPRINT_KEY = "test-email-fingerprint-key-that-is-long-enough-for-config"
ISSUER = "test-issuer"
AUDIENCE = "test-audience"

BASE_KWARGS = {
    "secret_key": SECRET_KEY,
    "refresh_hmac_key": REFRESH_HMAC_KEY,
    "refresh_secret_key": REFRESH_SECRET_KEY,
    "email_fingerprint_key": EMAIL_FINGERPRINT_KEY,
    "issuer": ISSUER,
    "audience": AUDIENCE,
}

EXPECTED_KEY_FIELD_NAMES = (
    "secret_key",
    "refresh_hmac_key",
    "refresh_secret_key",
    "email_fingerprint_key",
)

# Every key paired with each key listed before it, which it must differ from
EARLIER_KEY_PAIRS = [
    pytest.param(field_name, earlier_name, id=f"{field_name}_vs_{earlier_name}")
    for earlier_name, field_name in combinations(EXPECTED_KEY_FIELD_NAMES, 2)
]

# Every forbidden value as it is stored, in capitals and padded, which .strip().lower() accepts
PLACEHOLDER_KEYS = sorted(
    {
        variant
        for placeholder in FORBIDDEN_SECRETS
        for variant in (placeholder, placeholder.upper(), f"  {placeholder.title()}  ")
    }
)

EXPECTED_JWT_ALGORITHMS = ("HS256", "HS384", "HS512")
# The hash output size of each algorithm, the shortest HMAC key RFC 7518 allows for it
EXPECTED_MIN_SECRET_KEY_BYTES = {"HS256": 32, "HS384": 48, "HS512": 64}

DEFAULT_ACCESS_TOKEN_TTL = timedelta(minutes=15)
DEFAULT_SESSION_IDLE_TTL = timedelta(days=30)
DEFAULT_SESSION_MAX_TTL = timedelta(days=90)
DEFAULT_REFRESH_REUSE_GRACE = timedelta(seconds=30)
EXPECTED_MIN_SECRET_LENGTH = 32
EXPECTED_MIN_PASSWORD_LENGTH_FLOOR = 15


def make_config(**overrides: object) -> AuthConfig:
    return AuthConfig(**{**BASE_KWARGS, **overrides})  # type: ignore[arg-type]


def exact_message(message: str) -> str:
    return f"^{re.escape(message)}$"


class TestAuthConfig:
    def test_auth_config_optional_fields_not_given_use_defaults(self):
        config = make_config()

        assert config.jwt_algorithm == "HS256"
        assert config.access_token_ttl == DEFAULT_ACCESS_TOKEN_TTL
        assert config.session_idle_ttl == DEFAULT_SESSION_IDLE_TTL
        assert config.session_max_ttl == DEFAULT_SESSION_MAX_TTL
        assert config.refresh_reuse_grace == DEFAULT_REFRESH_REUSE_GRACE
        assert config.min_password_length == EXPECTED_MIN_PASSWORD_LENGTH_FLOOR

    def test_auth_config_limits_equal_documented_values(self):
        assert MIN_SECRET_LENGTH == EXPECTED_MIN_SECRET_LENGTH
        assert MIN_PASSWORD_LENGTH_FLOOR == EXPECTED_MIN_PASSWORD_LENGTH_FLOOR

    def test_auth_config_positional_arguments_raises_type_error(self):
        with pytest.raises(TypeError):
            AuthConfig(*BASE_KWARGS.values())  # type: ignore[misc]

    def test_auth_config_assignment_raises_frozen_instance_error(self):
        config = make_config()

        with pytest.raises(dataclasses.FrozenInstanceError):
            config.issuer = AUDIENCE  # type: ignore[misc]

    def test_auth_config_repr_excludes_key_values(self):
        config_repr = repr(make_config())

        assert all(BASE_KWARGS[name] not in config_repr for name in EXPECTED_KEY_FIELD_NAMES)


class TestKeyFields:
    @pytest.mark.parametrize("field_name", EXPECTED_KEY_FIELD_NAMES)
    def test_key_field_missing_raises_type_error(self, field_name: str):
        kwargs_without_key = {
            name: value for name, value in BASE_KWARGS.items() if name != field_name
        }

        with pytest.raises(TypeError, match=field_name):
            AuthConfig(**kwargs_without_key)  # type: ignore[arg-type]

    def test_key_fields_given_values_accepted(self):
        config = make_config()

        assert config.secret_key == SECRET_KEY
        assert config.refresh_hmac_key == REFRESH_HMAC_KEY
        assert config.refresh_secret_key == REFRESH_SECRET_KEY
        assert config.email_fingerprint_key == EMAIL_FINGERPRINT_KEY

    @pytest.mark.parametrize("value", PLACEHOLDER_KEYS, ids=repr)
    def test_key_field_placeholder_raises_value_error(self, value: str):
        field_name = "secret_key"

        with pytest.raises(
            ValueError, match=exact_message(f"{field_name} is a placeholder or empty.")
        ):
            make_config(**{field_name: value})

    @pytest.mark.parametrize("field_name", EXPECTED_KEY_FIELD_NAMES)
    def test_key_field_shorter_than_minimum_raises_value_error(self, field_name: str):
        too_short_key = "x" * (MIN_SECRET_LENGTH - 1)
        message = f"{field_name} must be at least {MIN_SECRET_LENGTH} characters."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(**{field_name: too_short_key})

    @pytest.mark.parametrize("field_name", EXPECTED_KEY_FIELD_NAMES)
    def test_key_field_exactly_minimum_length_accepted(self, field_name: str):
        shortest_key = "x" * MIN_SECRET_LENGTH

        config = make_config(**{field_name: shortest_key})

        assert getattr(config, field_name) == shortest_key

    @pytest.mark.parametrize("field_name, earlier_name", EARLIER_KEY_PAIRS)
    def test_key_field_same_as_earlier_key_raises_value_error(
        self, field_name: str, earlier_name: str
    ):
        message = f"{field_name} must differ from {earlier_name}."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(**{field_name: BASE_KWARGS[earlier_name]})

    def test_key_field_padded_copy_of_earlier_key_accepted(self):
        key_with_trailing_space = f"{SECRET_KEY} "

        config = make_config(refresh_hmac_key=key_with_trailing_space)

        assert config.refresh_hmac_key == key_with_trailing_space


class TestJwtClaimFields:
    def test_jwt_claim_fields_given_values_accepted(self):
        config = make_config()

        assert config.issuer == ISSUER
        assert config.audience == AUDIENCE

    @pytest.mark.parametrize(
        "field_name, value",
        [
            pytest.param("issuer", "", id="issuer_empty"),
            pytest.param("audience", " ", id="audience_only_spaces"),
        ],
    )
    def test_jwt_claim_field_blank_raises_value_error(self, field_name: str, value: str):
        with pytest.raises(ValueError, match=exact_message(f"{field_name} must not be empty.")):
            make_config(**{field_name: value})

    @pytest.mark.parametrize(
        "field_name, value",
        [
            pytest.param("issuer", " padded-value", id="issuer_leading_space"),
            pytest.param("audience", "padded-value\n", id="audience_trailing_newline"),
        ],
    )
    def test_jwt_claim_field_padded_value_raises_value_error(self, field_name: str, value: str):
        message = f"{field_name} must not start or end with whitespace."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(**{field_name: value})


class TestJwtAlgorithmField:
    @pytest.mark.parametrize("algorithm", EXPECTED_JWT_ALGORITHMS)
    def test_jwt_algorithm_hmac_algorithm_with_shortest_key_accepted(self, algorithm: str):
        shortest_key = "x" * EXPECTED_MIN_SECRET_KEY_BYTES[algorithm]

        config = make_config(jwt_algorithm=algorithm, secret_key=shortest_key)

        assert config.jwt_algorithm == algorithm

    # HS256 needs 32 bytes, which the general minimum key length already enforces
    @pytest.mark.parametrize("algorithm", ["HS384", "HS512"])
    def test_jwt_algorithm_secret_key_shorter_than_hash_raises_value_error(self, algorithm: str):
        min_key_bytes = EXPECTED_MIN_SECRET_KEY_BYTES[algorithm]
        message = f"secret_key must be at least {min_key_bytes} bytes for {algorithm}."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(jwt_algorithm=algorithm, secret_key="x" * (min_key_bytes - 1))

    @pytest.mark.parametrize(
        "algorithm",
        [
            pytest.param("RS256", id="asymmetric"),
            pytest.param("none", id="unsigned"),
            pytest.param("hs256", id="lowercase"),
            pytest.param("HS256 ", id="padded"),
        ],
    )
    def test_jwt_algorithm_other_algorithm_raises_value_error(self, algorithm: str):
        message = f"jwt_algorithm must be one of {', '.join(EXPECTED_JWT_ALGORITHMS)}."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(jwt_algorithm=algorithm)


class TestLifetimeFields:
    @pytest.mark.parametrize(
        "field_name", ["access_token_ttl", "session_idle_ttl", "session_max_ttl"]
    )
    def test_lifetime_field_zero_raises_value_error(self, field_name: str):
        with pytest.raises(ValueError, match=exact_message(f"{field_name} must be positive.")):
            make_config(**{field_name: timedelta(0)})

    def test_access_token_ttl_one_second_accepted(self):
        # The grace may not outlast the access token, so it is cut to the same second
        config = make_config(
            access_token_ttl=MIN_ACCESS_TOKEN_TTL, refresh_reuse_grace=MIN_ACCESS_TOKEN_TTL
        )

        assert config.access_token_ttl == MIN_ACCESS_TOKEN_TTL

    def test_access_token_ttl_below_one_second_raises_value_error(self):
        message = "access_token_ttl must be at least 1 second."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(access_token_ttl=MIN_ACCESS_TOKEN_TTL - timedelta(microseconds=1))

    def test_session_idle_ttl_one_second_accepted(self):
        config = make_config(session_idle_ttl=MIN_SESSION_IDLE_TTL)

        assert config.session_idle_ttl == MIN_SESSION_IDLE_TTL

    def test_session_idle_ttl_below_one_second_raises_value_error(self):
        message = "session_idle_ttl must be at least 1 second."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(session_idle_ttl=MIN_SESSION_IDLE_TTL - timedelta(microseconds=1))

    def test_refresh_reuse_grace_zero_accepted(self):
        no_grace = timedelta(0)

        assert make_config(refresh_reuse_grace=no_grace).refresh_reuse_grace == no_grace

    def test_refresh_reuse_grace_negative_raises_value_error(self):
        negative_grace = timedelta(seconds=-1)
        message = "refresh_reuse_grace must not be negative."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(refresh_reuse_grace=negative_grace)

    def test_refresh_reuse_grace_equal_to_access_token_ttl_accepted(self):
        # Shorter than the cap on the grace, so only the access token lifetime limits it
        short_access_token_ttl = MAX_REFRESH_REUSE_GRACE - timedelta(seconds=1)

        config = make_config(
            access_token_ttl=short_access_token_ttl, refresh_reuse_grace=short_access_token_ttl
        )

        assert config.refresh_reuse_grace == config.access_token_ttl == short_access_token_ttl

    def test_refresh_reuse_grace_greater_than_access_token_ttl_raises_value_error(self):
        message = "refresh_reuse_grace must not exceed access_token_ttl."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(refresh_reuse_grace=DEFAULT_ACCESS_TOKEN_TTL + timedelta(seconds=1))

    def test_refresh_reuse_grace_equal_to_cap_accepted(self):
        config = make_config(refresh_reuse_grace=MAX_REFRESH_REUSE_GRACE)

        assert config.refresh_reuse_grace == MAX_REFRESH_REUSE_GRACE

    # The access token outlives the cap, so only the cap turns the grace down
    def test_refresh_reuse_grace_greater_than_cap_raises_value_error(self):
        message = "refresh_reuse_grace must not exceed 300 seconds."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(refresh_reuse_grace=MAX_REFRESH_REUSE_GRACE + timedelta(seconds=1))

    def test_session_idle_ttl_equal_to_session_max_ttl_accepted(self):
        session_ttl = timedelta(days=60)

        config = make_config(session_idle_ttl=session_ttl, session_max_ttl=session_ttl)

        assert config.session_idle_ttl == config.session_max_ttl == session_ttl

    def test_session_idle_ttl_greater_than_session_max_ttl_raises_value_error(self):
        session_max_ttl = timedelta(days=60)
        message = "session_idle_ttl must not exceed session_max_ttl."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(
                session_idle_ttl=session_max_ttl + timedelta(days=1),
                session_max_ttl=session_max_ttl,
            )


class TestMinPasswordLengthField:
    def test_min_password_length_floor_accepted(self):
        config = make_config(min_password_length=MIN_PASSWORD_LENGTH_FLOOR)

        assert config.min_password_length == MIN_PASSWORD_LENGTH_FLOOR

    def test_min_password_length_below_floor_raises_value_error(self):
        message = f"min_password_length must be at least {MIN_PASSWORD_LENGTH_FLOOR}."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(min_password_length=MIN_PASSWORD_LENGTH_FLOOR - 1)

    def test_min_password_length_maximum_accepted(self):
        config = make_config(min_password_length=MAX_PASSWORD_LENGTH)

        assert config.min_password_length == MAX_PASSWORD_LENGTH

    def test_min_password_length_above_maximum_raises_value_error(self):
        message = f"min_password_length must not exceed {MAX_PASSWORD_LENGTH}."

        with pytest.raises(ValueError, match=exact_message(message)):
            make_config(min_password_length=MAX_PASSWORD_LENGTH + 1)
