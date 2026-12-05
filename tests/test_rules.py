import dataclasses
from datetime import UTC, datetime, timedelta

import pytest

from sessionwarden.config import AuthConfig
from sessionwarden.rules import (
    RefreshTokenMatch,
    calculate_new_session_expiry,
    calculate_refreshed_session_expiry,
    classify_refresh_secret,
    is_session_active,
)

SESSION_IDLE_TTL = timedelta(days=30)
SESSION_MAX_TTL = timedelta(days=90)
REFRESH_REUSE_GRACE = timedelta(seconds=30)

CONFIG = AuthConfig(
    secret_key="test-secret-key-that-is-long-enough-for-rules",
    refresh_hmac_key="test-refresh-hmac-key-that-is-long-enough-for-rules",
    refresh_secret_key="test-refresh-secret-key-that-is-long-enough-for-rules",
    email_fingerprint_key="test-email-fingerprint-key-that-is-long-enough-for-rules",
    issuer="test-issuer",
    audience="test-audience",
    session_idle_ttl=SESSION_IDLE_TTL,
    session_max_ttl=SESSION_MAX_TTL,
    refresh_reuse_grace=REFRESH_REUSE_GRACE,
)
NO_GRACE_CONFIG = dataclasses.replace(CONFIG, refresh_reuse_grace=timedelta(0))

NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
ONE_SECOND = timedelta(seconds=1)
ONE_DAY = timedelta(days=1)

CURRENT_HASH = "current-secret-hash"
PREVIOUS_HASH = "previous-secret-hash"
OTHER_HASH = "other-secret-hash"


class TestCalculateNewSessionExpiry:
    def test_calculate_new_session_expiry_returns_now_plus_idle_ttl(self):
        assert calculate_new_session_expiry(now=NOW, config=CONFIG) == NOW + SESSION_IDLE_TTL


class TestCalculateRefreshedSessionExpiry:
    def test_calculate_refreshed_session_expiry_young_session_returns_now_plus_idle_ttl(self):
        created_at = NOW - ONE_DAY

        expires_at = calculate_refreshed_session_expiry(
            created_at=created_at, now=NOW, config=CONFIG
        )

        assert expires_at == NOW + SESSION_IDLE_TTL

    def test_calculate_refreshed_session_expiry_session_near_max_ttl_returns_max_lifetime_end(self):
        # The idle window would reach past the maximum lifetime, so the maximum wins
        created_at = NOW - SESSION_MAX_TTL + ONE_DAY

        expires_at = calculate_refreshed_session_expiry(
            created_at=created_at, now=NOW, config=CONFIG
        )

        assert expires_at == created_at + SESSION_MAX_TTL


class TestIsSessionActive:
    def test_is_session_active_unrevoked_unexpired_session_returns_true(self):
        assert is_session_active(revoked_at=None, expires_at=NOW + ONE_SECOND, now=NOW) is True

    def test_is_session_active_session_expiring_now_returns_false(self):
        assert is_session_active(revoked_at=None, expires_at=NOW, now=NOW) is False

    def test_is_session_active_expired_session_returns_false(self):
        assert is_session_active(revoked_at=None, expires_at=NOW - ONE_SECOND, now=NOW) is False

    def test_is_session_active_revoked_session_returns_false(self):
        revoked_at = NOW - ONE_SECOND

        assert is_session_active(revoked_at=revoked_at, expires_at=NOW + ONE_DAY, now=NOW) is False


class TestClassifyRefreshSecret:
    def classify(
        self,
        secret_hash: str,
        *,
        previous_hash: str | None = PREVIOUS_HASH,
        rotated_at: datetime | None = NOW,
        config: AuthConfig = CONFIG,
    ) -> RefreshTokenMatch:
        return classify_refresh_secret(
            secret_hash,
            current_hash=CURRENT_HASH,
            previous_hash=previous_hash,
            rotated_at=rotated_at,
            now=NOW,
            config=config,
        )

    def test_classify_refresh_secret_current_secret_returns_current(self):
        assert self.classify(CURRENT_HASH) is RefreshTokenMatch.CURRENT

    def test_classify_refresh_secret_never_rotated_session_current_secret_returns_current(self):
        match = self.classify(CURRENT_HASH, previous_hash=None, rotated_at=None)

        assert match is RefreshTokenMatch.CURRENT

    def test_classify_refresh_secret_previous_secret_within_grace_returns_previous_in_grace(self):
        match = self.classify(PREVIOUS_HASH, rotated_at=NOW - ONE_SECOND)

        assert match is RefreshTokenMatch.PREVIOUS_IN_GRACE

    def test_classify_refresh_secret_previous_secret_at_grace_end_returns_previous_in_grace(self):
        match = self.classify(PREVIOUS_HASH, rotated_at=NOW - REFRESH_REUSE_GRACE)

        assert match is RefreshTokenMatch.PREVIOUS_IN_GRACE

    def test_classify_refresh_secret_previous_secret_after_grace_returns_mismatch(self):
        match = self.classify(PREVIOUS_HASH, rotated_at=NOW - REFRESH_REUSE_GRACE - ONE_SECOND)

        assert match is RefreshTokenMatch.MISMATCH

    def test_classify_refresh_secret_zero_grace_previous_secret_returns_mismatch(self):
        match = self.classify(PREVIOUS_HASH, rotated_at=NOW - ONE_SECOND, config=NO_GRACE_CONFIG)

        assert match is RefreshTokenMatch.MISMATCH

    # A refresh in the same instant as the rotation: no time has passed, yet the grace is off
    def test_classify_refresh_secret_zero_grace_previous_secret_at_rotation_returns_mismatch(
        self,
    ):
        match = self.classify(PREVIOUS_HASH, rotated_at=NOW, config=NO_GRACE_CONFIG)

        assert match is RefreshTokenMatch.MISMATCH

    def test_classify_refresh_secret_other_secret_returns_mismatch(self):
        assert self.classify(OTHER_HASH) is RefreshTokenMatch.MISMATCH

    @pytest.mark.parametrize(
        ("previous_hash", "rotated_at"),
        [
            pytest.param(None, NOW, id="no_previous_hash"),
            pytest.param(PREVIOUS_HASH, None, id="no_rotation_time"),
        ],
    )
    def test_classify_refresh_secret_incomplete_rotation_returns_mismatch(
        self, previous_hash: str | None, rotated_at: datetime | None
    ):
        match = self.classify(PREVIOUS_HASH, previous_hash=previous_hash, rotated_at=rotated_at)

        assert match is RefreshTokenMatch.MISMATCH
