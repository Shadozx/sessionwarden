import hashlib
import hmac
import re

FINGERPRINT_HEX_LENGTH = 16
# The size of users.email; an address any longer could be neither stored nor looked up
EMAIL_MAX_LENGTH = 255

# Shape of an address as stored in users.email: ASCII only, already lower-cased.
# The local part allows the RFC 5322 atext set, so it never rejects an ASCII
# address that EmailStr accepted.
STORED_EMAIL_PATTERN = re.compile(r"[a-z0-9!#$%&'*+/=?^_`{|}~.-]+@[a-z0-9-]+(\.[a-z0-9-]+)+")


def normalize_email(email: str) -> str:
    """Canonical form of an address, used both to store it and to look it up.

    Only an ASCII address is lower-cased. Lower-casing turns some other characters into ASCII
    ones (the Kelvin sign into "k"), so an unsupported address would become someone else's
    supported one; kept as it is, it fails is_supported_email instead.
    """

    stripped = email.strip()

    return stripped.lower() if stripped.isascii() else stripped


def is_supported_email(email: str) -> bool:
    """Whether a normalized address fits what the users table stores.

    Non-ASCII local parts and internationalized domains are not supported:
    case folding and comparing them has no single answer that every mail
    provider agrees on. Nor is an address longer than the column: the length is
    checked first, so the pattern never scans a long string.
    """

    return len(email) <= EMAIL_MAX_LENGTH and STORED_EMAIL_PATTERN.fullmatch(email) is not None


# Keyed, because emails have little entropy: a plain hash is reversed with a list of known addresses.
def fingerprint_email(email: str, *, key: str) -> str:
    """Short stable identifier of an address for logs, which never contain the address itself."""

    message = f"log-email:{normalize_email(email)}"
    # surrogatepass encodes a lone surrogate too: an address that is no valid text still gets a
    # fingerprint, where a UnicodeEncodeError would carry the whole address into a traceback.
    # Any other string encodes as before, so fingerprints already logged still match.
    digest = hmac.new(
        key.encode(), message.encode(errors="surrogatepass"), hashlib.sha256
    ).hexdigest()

    return digest[:FINGERPRINT_HEX_LENGTH]
