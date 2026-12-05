"""Session rules: pure functions of time and stored values, with no storage and no tokens."""

import enum
import hmac
from datetime import datetime, timedelta

from sessionwarden.config import AuthConfig

# The generation of a new session's refresh secret; every rotation adds one
INITIAL_REFRESH_GENERATION = 0
# Version of the password a new user starts with
INITIAL_PASSWORD_VERSION = 0
# A refresh that would leave the session less than this is turned down as an expired one: token
# times are checked in whole seconds, so its access token could be expired as it is issued
MIN_REFRESHED_SESSION_LIFETIME = timedelta(seconds=1)


# A str mixin rather than StrEnum, the same as every enum of the library
class RefreshTokenMatch(str, enum.Enum):
    CURRENT = "CURRENT"
    PREVIOUS_IN_GRACE = "PREVIOUS_IN_GRACE"
    MISMATCH = "MISMATCH"


def calculate_new_session_expiry(*, now: datetime, config: AuthConfig) -> datetime:
    return now + config.session_idle_ttl


def calculate_refreshed_session_expiry(
    *, created_at: datetime, now: datetime, config: AuthConfig
) -> datetime:
    # Activity extends a session, but never past its maximum lifetime from creation
    return min(now + config.session_idle_ttl, created_at + config.session_max_ttl)


def is_session_active(*, revoked_at: datetime | None, expires_at: datetime, now: datetime) -> bool:
    # The repository queries use the same boundary: a session expiring exactly now is expired
    return revoked_at is None and expires_at > now


def classify_refresh_secret(
    secret_hash: str,
    *,
    current_hash: str,
    previous_hash: str | None,
    rotated_at: datetime | None,
    now: datetime,
    config: AuthConfig,
) -> RefreshTokenMatch:
    """Which stored secret a presented one matches; hashes are compared in constant time.

    The previous secret still counts within the grace window after a rotation, so a client
    whose refresh response got lost can repeat the request. Any other secret is a reuse. A zero
    window turns the grace off: the previous secret never counts, not even at the instant of
    the rotation.
    """

    if hmac.compare_digest(secret_hash, current_hash):
        return RefreshTokenMatch.CURRENT

    if (
        config.refresh_reuse_grace > timedelta(0)
        and previous_hash is not None
        and rotated_at is not None
        and hmac.compare_digest(secret_hash, previous_hash)
        and now - rotated_at <= config.refresh_reuse_grace
    ):
        return RefreshTokenMatch.PREVIOUS_IN_GRACE

    return RefreshTokenMatch.MISMATCH
