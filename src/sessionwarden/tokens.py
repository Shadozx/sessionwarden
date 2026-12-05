"""Access and refresh token formats.

The formats are fixed for good: changing a message string, the claims, their order or the
type of a time claim changes every token and every derived secret already issued.
"""

import base64
import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime
from typing import Any, NamedTuple
from uuid import UUID

import jwt

from sessionwarden.config import AuthConfig
from sessionwarden.errors import InvalidToken

# Every claim create_access_token writes; a token without one of them was not issued here
ACCESS_TOKEN_REQUIRED_CLAIMS = ("sub", "sid", "exp", "iat", "iss", "aud")
# A token this library issues is a few hundred characters, more only with a long issuer or
# audience; anything far longer is turned down before PyJWT decodes and parses it
MAX_ACCESS_TOKEN_LENGTH = 8192

REFRESH_TOKEN_PART_COUNT = 3
# A token this library issues is 145 characters; anything far longer is not one of its tokens
# and is rejected before it is split or hashed
MAX_REFRESH_TOKEN_LENGTH = 256


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str
    # Lifetime of the access token in seconds, so a client knows when to refresh
    expires_in: int


class ParsedRefreshToken(NamedTuple):
    session_id: UUID
    secret: str
    signature: str


def hash_refresh_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def parse_refresh_token(token: str) -> ParsedRefreshToken | None:
    if len(token) > MAX_REFRESH_TOKEN_LENGTH:
        return None
    # The format is ASCII only; anything else, a lone surrogate among it, would fail to encode
    # when the signature is checked
    if not token.isascii():
        return None

    parts = token.split(".")
    if len(parts) != REFRESH_TOKEN_PART_COUNT or not all(parts):
        return None

    session_id, secret, signature = parts
    try:
        parsed_session_id = UUID(session_id)
    except ValueError:
        return None
    # UUID() also reads braces, a urn: prefix, upper case and missing hyphens; only the form
    # the library writes is accepted, so a token has a single spelling
    if str(parsed_session_id) != session_id:
        return None

    return ParsedRefreshToken(parsed_session_id, secret, signature)


class TokenCodec:
    """Token operations that need the keys from AuthConfig.

    The issue time is passed in rather than read from a clock, so the caller owns time and
    the same input always gives the same token.
    """

    def __init__(self, config: AuthConfig):
        self._config = config

    def create_access_token(
        self, *, user_id: str, session_id: UUID, now: datetime, expires_at: datetime | None = None
    ) -> str:
        """An access token issued at now, valid for access_token_ttl or until expires_at if given.

        expires_at lets the token end with its session rather than outlive it.
        """

        # Float timestamps from .timestamp() and this claim order are part of the format
        claims = {
            "sub": user_id,
            "sid": str(session_id),
            "exp": (
                expires_at if expires_at is not None else now + self._config.access_token_ttl
            ).timestamp(),
            "iat": now.timestamp(),
            "iss": self._config.issuer,
            "aud": self._config.audience,
        }

        return jwt.encode(claims, self._config.secret_key, algorithm=self._config.jwt_algorithm)

    def decode_access_token(self, token: str, *, now: datetime) -> dict[str, Any]:
        """Claims of a valid access token at the given time; InvalidToken otherwise.

        The time claims are checked against now rather than the system clock, so the caller
        owns time here too. The check is the one PyJWT 2.15 makes: each time claim is cut to
        whole seconds with int(), a token expires once int(exp) <= now, and a token issued or
        made valid in the future (int(iat) > now, int(nbf) > now) is rejected. The library never
        writes nbf, but a token that has it is held to it.
        """

        if len(token) > MAX_ACCESS_TOKEN_LENGTH:
            raise InvalidToken
        # A JWT is ASCII only; PyJWT would fail to encode anything else, a lone surrogate among it
        if not token.isascii():
            raise InvalidToken

        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                self._config.secret_key,
                algorithms=[self._config.jwt_algorithm],
                issuer=self._config.issuer,
                audience=self._config.audience,
                # issuer and audience already reject a missing claim, require makes it explicit.
                # strict_aud stays off: only this library mints tokens, and it always writes a
                # string.
                options={
                    "require": list(ACCESS_TOKEN_REQUIRED_CLAIMS),
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
        except jwt.PyJWTError as err:
            raise InvalidToken from err

        try:
            expires_at = int(claims["exp"])
            issued_at = int(claims["iat"])
            not_before = int(claims["nbf"]) if "nbf" in claims else None
        except (ValueError, TypeError, OverflowError) as err:
            raise InvalidToken from err

        timestamp = now.timestamp()
        if expires_at <= timestamp or issued_at > timestamp:
            raise InvalidToken
        if not_before is not None and not_before > timestamp:
            raise InvalidToken

        return claims

    def derive_refresh_secret(self, session_id: UUID, generation: int) -> str:
        message = f"refresh-secret:{session_id}:{generation}"
        digest = hmac.new(
            self._config.refresh_secret_key.encode(), message.encode(), hashlib.sha256
        )

        return base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode()

    def create_refresh_token(self, session_id: UUID, secret: str) -> str:
        return f"{session_id}.{secret}.{self._sign_refresh_token(session_id, secret)}"

    def verify_refresh_token_signature(self, session_id: UUID, secret: str, signature: str) -> bool:
        expected_signature = self._sign_refresh_token(session_id, secret)

        return hmac.compare_digest(expected_signature.encode(), signature.encode())

    def _sign_refresh_token(self, session_id: UUID, secret: str) -> str:
        message = f"refresh-token:{session_id}.{secret}"

        return hmac.new(
            self._config.refresh_hmac_key.encode(), message.encode(), hashlib.sha256
        ).hexdigest()
