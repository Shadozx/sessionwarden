"""Settings the application passes to the library, checked once when the config is created."""

from dataclasses import dataclass, field
from datetime import timedelta

from sessionwarden.passwords import MAX_PASSWORD_LENGTH

FORBIDDEN_SECRETS = frozenset({"", "changeme", "secret"})
MIN_SECRET_LENGTH = 32

# Every key must differ from the keys listed before it, so one leaked or reused value
# never serves two purposes
KEY_FIELD_NAMES = ("secret_key", "refresh_hmac_key", "refresh_secret_key", "email_fingerprint_key")

# HMAC only: asymmetric algorithms need a key pair and come with token checks shared
# between services
ALLOWED_JWT_ALGORITHMS = ("HS256", "HS384", "HS512")
# An HMAC key shorter than the hash output weakens the signature (RFC 7518, section 3.2)
MIN_SECRET_KEY_BYTES_BY_ALGORITHM = {"HS256": 32, "HS384": 48, "HS512": 64}

# Both the default and the lowest allowed minimum: the library has no second factor, and a
# password alone needs at least 15 characters (NIST SP 800-63B rev. 4)
MIN_PASSWORD_LENGTH_FLOOR = 15

LIFETIME_FIELD_NAMES = ("access_token_ttl", "session_idle_ttl", "session_max_ttl")

# Token times are checked in whole seconds, so an access token shorter than this could be
# expired as it is issued, and the client would refresh on every request
MIN_ACCESS_TOKEN_TTL = timedelta(seconds=1)
# The same whole seconds bound a session: an access token expires with its session, and a refresh
# that would leave the session less than a second is turned down. A shorter idle lifetime would
# issue tokens expired at once from sessions that can never be refreshed.
MIN_SESSION_IDLE_TTL = timedelta(seconds=1)

# The grace window only covers the retry of a refresh whose answer was lost, which takes seconds,
# or a few minutes for a mobile app paused in the background. A cap of its own, whatever the
# access token lifetime, keeps a configuration from turning reuse detection off.
MAX_REFRESH_REUSE_GRACE = timedelta(minutes=5)


@dataclass(frozen=True, kw_only=True)
class AuthConfig:
    # Kept out of repr, so a logged config or a traceback never shows a key
    secret_key: str = field(repr=False)
    refresh_hmac_key: str = field(repr=False)
    refresh_secret_key: str = field(repr=False)
    email_fingerprint_key: str = field(repr=False)

    issuer: str
    audience: str
    jwt_algorithm: str = "HS256"

    access_token_ttl: timedelta = timedelta(minutes=15)
    session_idle_ttl: timedelta = timedelta(days=30)
    session_max_ttl: timedelta = timedelta(days=90)
    refresh_reuse_grace: timedelta = timedelta(seconds=30)

    min_password_length: int = MIN_PASSWORD_LENGTH_FLOOR

    def __post_init__(self) -> None:
        self._check_keys()
        self._check_jwt_claims()
        self._check_jwt_algorithm()
        self._check_lifetimes()
        self._check_min_password_length()

    def _check_keys(self) -> None:
        for index, name in enumerate(KEY_FIELD_NAMES):
            value = getattr(self, name)
            if value.strip().lower() in FORBIDDEN_SECRETS:
                raise ValueError(f"{name} is a placeholder or empty.")
            if len(value) < MIN_SECRET_LENGTH:
                raise ValueError(f"{name} must be at least {MIN_SECRET_LENGTH} characters.")
            # The comparison is exact: it catches a copied key, not a similar one
            for earlier_name in KEY_FIELD_NAMES[:index]:
                if value == getattr(self, earlier_name):
                    raise ValueError(f"{name} must differ from {earlier_name}.")

    def _check_jwt_claims(self) -> None:
        # Compared with the token claim as is: edge whitespace is rejected rather than trimmed,
        # so every service reads the same value
        for name in ("issuer", "audience"):
            value = getattr(self, name)
            if not value.strip():
                raise ValueError(f"{name} must not be empty.")
            if value != value.strip():
                raise ValueError(f"{name} must not start or end with whitespace.")

    def _check_jwt_algorithm(self) -> None:
        if self.jwt_algorithm not in ALLOWED_JWT_ALGORITHMS:
            allowed = ", ".join(ALLOWED_JWT_ALGORITHMS)
            raise ValueError(f"jwt_algorithm must be one of {allowed}.")
        min_key_bytes = MIN_SECRET_KEY_BYTES_BY_ALGORITHM[self.jwt_algorithm]
        if len(self.secret_key.encode()) < min_key_bytes:
            raise ValueError(
                f"secret_key must be at least {min_key_bytes} bytes for {self.jwt_algorithm}."
            )

    def _check_lifetimes(self) -> None:
        for name in LIFETIME_FIELD_NAMES:
            if getattr(self, name) <= timedelta(0):
                raise ValueError(f"{name} must be positive.")
        if self.access_token_ttl < MIN_ACCESS_TOKEN_TTL:
            raise ValueError("access_token_ttl must be at least 1 second.")
        if self.session_idle_ttl < MIN_SESSION_IDLE_TTL:
            raise ValueError("session_idle_ttl must be at least 1 second.")
        if self.refresh_reuse_grace < timedelta(0):
            raise ValueError("refresh_reuse_grace must not be negative.")
        # Within the window an old token passes without reuse detection, so a long window turns
        # detection off; it only covers a retry of a refresh whose answer was lost
        if self.refresh_reuse_grace > self.access_token_ttl:
            raise ValueError("refresh_reuse_grace must not exceed access_token_ttl.")
        if self.refresh_reuse_grace > MAX_REFRESH_REUSE_GRACE:
            max_seconds = int(MAX_REFRESH_REUSE_GRACE.total_seconds())
            raise ValueError(f"refresh_reuse_grace must not exceed {max_seconds} seconds.")
        if self.session_idle_ttl > self.session_max_ttl:
            raise ValueError("session_idle_ttl must not exceed session_max_ttl.")

    def _check_min_password_length(self) -> None:
        if self.min_password_length < MIN_PASSWORD_LENGTH_FLOOR:
            raise ValueError(f"min_password_length must be at least {MIN_PASSWORD_LENGTH_FLOOR}.")
        if self.min_password_length > MAX_PASSWORD_LENGTH:
            raise ValueError(f"min_password_length must not exceed {MAX_PASSWORD_LENGTH}.")
