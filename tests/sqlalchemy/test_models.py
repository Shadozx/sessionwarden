import pytest

from sessionwarden.sqlalchemy import revoked_reason_check
from tests.sqlalchemy.models import IntKeyUser, UuidKeyUser

USER_MODELS = [
    pytest.param(IntKeyUser, id="int_key"),
    pytest.param(UuidKeyUser, id="uuid_key"),
]


@pytest.mark.parametrize("user_model", USER_MODELS)
class TestUserAuthMixin:
    class TestValidateEmail:
        def test_validate_email_mixed_case_with_spaces_sets_normalized_email(
            self, user_model: type[IntKeyUser | UuidKeyUser]
        ):
            assert user_model(email="  Alice@Example.com  ").email == "alice@example.com"

        def test_validate_email_apostrophe_sets_email(
            self, user_model: type[IntKeyUser | UuidKeyUser]
        ):
            # Email schemas accept it, so the model must not turn it into a 500
            email = "o'connor@example.com"

            assert user_model(email=email).email == email

        @pytest.mark.parametrize(
            "email",
            [
                "користувач@example.com",
                "user@münchen.de",
                "invalid-email",
                # The Kelvin sign, which lower-cases to the ASCII "k" of kate@example.com
                "Kate@example.com",
            ],
        )
        def test_validate_email_unsupported_address_raises_value_error(
            self, user_model: type[IntKeyUser | UuidKeyUser], email: str
        ):
            with pytest.raises(ValueError, match="^Invalid email address$"):
                user_model(email=email)

        def test_validate_email_empty_value_raises_value_error(
            self, user_model: type[IntKeyUser | UuidKeyUser]
        ):
            with pytest.raises(ValueError, match="^Email is required$"):
                user_model(email="")


class TestRevokedReasonCheck:
    def test_revoked_reason_check_returns_new_constraint_on_every_call(self):
        # A constraint belongs to the one table it is attached to, so models cannot share one
        assert revoked_reason_check() is not revoked_reason_check()
