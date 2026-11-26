"""Errors the library raises; the application maps them to its own responses and messages."""


class AuthError(Exception):
    """Base class for every error raised by sessionwarden."""


class InvalidCredentials(AuthError):
    """Unknown email or wrong password on login."""


class CurrentPasswordIncorrect(AuthError):
    """Wrong current password on a password change."""


class PasswordTooShort(AuthError):
    """A new password is shorter than AuthConfig.min_password_length."""

    def __init__(self, min_length: int):
        self.min_length = min_length
        super().__init__(f"Password must be at least {min_length} characters")


class PasswordTooLong(AuthError):
    """A new password is longer than MAX_PASSWORD_LENGTH."""

    def __init__(self, max_length: int):
        self.max_length = max_length
        super().__init__(f"Password must be at most {max_length} characters")


class PasswordInvalidCharacters(AuthError):
    """A new password holds a character its owner could not see or type again."""

    def __init__(self) -> None:
        super().__init__("Password contains invalid characters")


class InvalidToken(AuthError):
    """A refresh or access token is rejected; the reason is logged, never exposed."""


class AuthServiceBusy(AuthError):
    """The password hasher has no room for another task."""

    def __init__(self, pending_count: int):
        self.pending_count = pending_count
        super().__init__("Password hash queue is full")


class EmailAlreadyRegistered(AuthError):
    """The email already belongs to a user."""


class SessionNotFound(AuthError):
    """The session does not exist or belongs to another user."""


class UserNotFound(AuthError):
    """The user a valid session or request points to no longer exists."""
