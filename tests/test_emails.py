import pytest

from sessionwarden.emails import is_supported_email, normalize_email

NORMALIZED_EMAIL = "user@example.com"
PADDED_EMAIL = f" \t{NORMALIZED_EMAIL}\n "
MIXED_CASE_EMAIL = "User@Example.COM"


class TestNormalizeEmail:
    def test_normalize_email_padded_address_returns_stripped_address(self):
        assert normalize_email(PADDED_EMAIL) == NORMALIZED_EMAIL

    def test_normalize_email_mixed_case_address_returns_lowercase_address(self):
        assert normalize_email(MIXED_CASE_EMAIL) == NORMALIZED_EMAIL

    def test_normalize_email_normalized_address_returns_same_address(self):
        assert normalize_email(NORMALIZED_EMAIL) == NORMALIZED_EMAIL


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
