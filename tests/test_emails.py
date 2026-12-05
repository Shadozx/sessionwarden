import hashlib
import hmac

import pytest

from sessionwarden.emails import (
    FINGERPRINT_HEX_LENGTH,
    MAX_EMAIL_LENGTH,
    fingerprint_email,
    is_supported_email,
    normalize_email,
)

NORMALIZED_EMAIL = "user@example.com"
EMAIL_DOMAIN = "@example.com"
# Fills the users.email column exactly
LONGEST_EMAIL = "a" * (MAX_EMAIL_LENGTH - len(EMAIL_DOMAIN)) + EMAIL_DOMAIN
PADDED_EMAIL = f" \t{NORMALIZED_EMAIL}\n "
MIXED_CASE_EMAIL = "User@Example.COM"
NON_ASCII_MIXED_CASE_EMAIL = "Üser@Example.COM"
# Neither can be encoded as UTF-8: each holds a different lone surrogate
LONE_SURROGATE_EMAIL = "us\ud800er@example.com"
OTHER_LONE_SURROGATE_EMAIL = "us\udfffer@example.com"
# Starts with the Kelvin sign, which lower-cases to the ASCII "k" of kate@example.com
KELVIN_SIGN_EMAIL = "Kate@example.com"

FINGERPRINT_KEY = "test-email-fingerprint-key-that-is-long-enough"
EXPECTED_FINGERPRINT_HEX_LENGTH = 16

# Made once by the code fingerprint_email was extracted from, so fingerprints in
# logs written before the extraction still match
ORIGINAL_FINGERPRINT_KEY = "vector-email-fingerprint-key-for-compatibility-tests"
ORIGINAL_EMAIL = "User@Example.com"
ORIGINAL_FINGERPRINT = "37024f0c784df1ea"


class TestNormalizeEmail:
    def test_normalize_email_padded_address_returns_stripped_address(self):
        assert normalize_email(PADDED_EMAIL) == NORMALIZED_EMAIL

    def test_normalize_email_mixed_case_address_returns_lowercase_address(self):
        assert normalize_email(MIXED_CASE_EMAIL) == NORMALIZED_EMAIL

    def test_normalize_email_normalized_address_returns_same_address(self):
        assert normalize_email(NORMALIZED_EMAIL) == NORMALIZED_EMAIL

    def test_normalize_email_non_ascii_address_returns_stripped_address_as_is(self):
        assert normalize_email(f" {NON_ASCII_MIXED_CASE_EMAIL} ") == NON_ASCII_MIXED_CASE_EMAIL

    def test_normalize_email_kelvin_sign_returns_unsupported_address(self):
        normalized = normalize_email(KELVIN_SIGN_EMAIL)

        assert normalized == KELVIN_SIGN_EMAIL
        assert is_supported_email(normalized) is False


class TestIsSupportedEmail:
    @pytest.mark.parametrize(
        "email",
        [
            pytest.param(NORMALIZED_EMAIL, id="plain"),
            pytest.param("user.name+tag!#$%&'*/=?^_`{|}~-@example.com", id="atext_symbols"),
            pytest.param("user@mail.example.co.uk", id="several_domain_labels"),
            pytest.param("user1@my-host1.example.com", id="digits_and_hyphen"),
            pytest.param("user@xn--exmple-cua.com", id="punycode_domain"),
        ],
    )
    def test_is_supported_email_stored_shape_returns_true(self, email: str):
        assert is_supported_email(email) is True

    @pytest.mark.parametrize(
        "email",
        [
            pytest.param("üser@example.com", id="non_ascii_local_part"),
            pytest.param("user@exämple.com", id="internationalized_domain"),
            pytest.param("user@localhost", id="domain_without_dot"),
            pytest.param(MIXED_CASE_EMAIL, id="not_lowercased"),
            pytest.param(PADDED_EMAIL, id="not_stripped"),
            pytest.param("user.example.com", id="missing_at"),
            pytest.param("@example.com", id="empty_local_part"),
            pytest.param("user name@example.com", id="space_in_local_part"),
            pytest.param("user@@example.com", id="double_at"),
        ],
    )
    def test_is_supported_email_other_shape_returns_false(self, email: str):
        assert is_supported_email(email) is False

    def test_is_supported_email_address_as_long_as_column_returns_true(self):
        assert len(LONGEST_EMAIL) == MAX_EMAIL_LENGTH
        assert is_supported_email(LONGEST_EMAIL) is True

    def test_is_supported_email_address_longer_than_column_returns_false(self):
        assert is_supported_email(f"a{LONGEST_EMAIL}") is False


class TestFingerprintEmail:
    def test_fingerprint_email_returns_prefixed_hmac(self):
        message = f"log-email:{NORMALIZED_EMAIL}"
        expected_fingerprint = hmac.new(
            FINGERPRINT_KEY.encode(), message.encode(), hashlib.sha256
        ).hexdigest()[:EXPECTED_FINGERPRINT_HEX_LENGTH]

        fingerprint = fingerprint_email(NORMALIZED_EMAIL, key=FINGERPRINT_KEY)

        assert fingerprint == expected_fingerprint
        assert len(fingerprint) == FINGERPRINT_HEX_LENGTH == EXPECTED_FINGERPRINT_HEX_LENGTH
        assert NORMALIZED_EMAIL not in fingerprint

    def test_fingerprint_email_mixed_case_returns_same_fingerprint(self):
        assert fingerprint_email(MIXED_CASE_EMAIL, key=FINGERPRINT_KEY) == fingerprint_email(
            NORMALIZED_EMAIL, key=FINGERPRINT_KEY
        )

    def test_fingerprint_email_other_address_returns_different_fingerprint(self):
        other_email = f"other-{NORMALIZED_EMAIL}"

        assert fingerprint_email(NORMALIZED_EMAIL, key=FINGERPRINT_KEY) != fingerprint_email(
            other_email, key=FINGERPRINT_KEY
        )

    def test_fingerprint_email_other_key_returns_different_fingerprint(self):
        rotated_key = f"{FINGERPRINT_KEY}-rotated"

        assert fingerprint_email(NORMALIZED_EMAIL, key=FINGERPRINT_KEY) != fingerprint_email(
            NORMALIZED_EMAIL, key=rotated_key
        )

    def test_fingerprint_email_original_address_returns_original_fingerprint(self):
        fingerprint = fingerprint_email(ORIGINAL_EMAIL, key=ORIGINAL_FINGERPRINT_KEY)

        assert fingerprint == ORIGINAL_FINGERPRINT

    # An address from a JSON "\ud800" escape, fingerprinted before any check turned it down
    def test_fingerprint_email_lone_surrogate_returns_fingerprint(self):
        fingerprint = fingerprint_email(LONE_SURROGATE_EMAIL, key=FINGERPRINT_KEY)

        assert len(fingerprint) == FINGERPRINT_HEX_LENGTH
        assert fingerprint != fingerprint_email(OTHER_LONE_SURROGATE_EMAIL, key=FINGERPRINT_KEY)
        assert fingerprint != fingerprint_email(NORMALIZED_EMAIL, key=FINGERPRINT_KEY)
