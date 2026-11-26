import pytest

from sessionwarden.errors import (
    AuthError,
    AuthServiceBusy,
    CurrentPasswordIncorrect,
    EmailAlreadyRegistered,
    InvalidCredentials,
    InvalidToken,
    PasswordInvalidCharacters,
    PasswordTooLong,
    PasswordTooShort,
    SessionNotFound,
    UserNotFound,
)

PENDING_COUNT = 20
MIN_LENGTH = 15
MAX_LENGTH = 128


class TestAuthError:
    @pytest.mark.parametrize(
        "error_class",
        [
            pytest.param(InvalidCredentials, id="invalid_credentials"),
            pytest.param(CurrentPasswordIncorrect, id="current_password_incorrect"),
            pytest.param(PasswordTooShort, id="password_too_short"),
            pytest.param(PasswordTooLong, id="password_too_long"),
            pytest.param(PasswordInvalidCharacters, id="password_invalid_characters"),
            pytest.param(InvalidToken, id="invalid_token"),
            pytest.param(AuthServiceBusy, id="auth_service_busy"),
            pytest.param(EmailAlreadyRegistered, id="email_already_registered"),
            pytest.param(SessionNotFound, id="session_not_found"),
            pytest.param(UserNotFound, id="user_not_found"),
        ],
    )
    def test_issubclass_library_error_returns_true(self, error_class: type[Exception]):
        assert issubclass(error_class, AuthError)


class TestAuthServiceBusy:
    def test_init_pending_count_sets_pending_count(self):
        error = AuthServiceBusy(PENDING_COUNT)

        assert error.pending_count == PENDING_COUNT


class TestPasswordTooShort:
    def test_init_min_length_sets_min_length(self):
        error = PasswordTooShort(MIN_LENGTH)

        assert error.min_length == MIN_LENGTH


class TestPasswordTooLong:
    def test_init_max_length_sets_max_length(self):
        error = PasswordTooLong(MAX_LENGTH)

        assert error.max_length == MAX_LENGTH
