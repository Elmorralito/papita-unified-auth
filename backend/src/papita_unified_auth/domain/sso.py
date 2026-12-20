"""Pure single sign-on protocol rules: PKCE S256, session digests and MFA evidence."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Iterable

_S256_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_CODE_VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
MFA_AMR_VALUES: frozenset[str] = frozenset({"mfa", "otp", "sms", "hwk", "swk"})


def pkce_s256_challenge(verifier: str) -> str:
    """Return the RFC 7636 ``S256`` challenge for ``verifier``.

    Raises:
        ValueError: ``verifier`` is not 43-128 unreserved ASCII characters.
    """
    if not _CODE_VERIFIER.fullmatch(verifier):
        raise ValueError("code verifier must be 43-128 characters of [A-Za-z0-9._~-]")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def pkce_s256_matches(verifier: str, challenge: str) -> bool:
    """Constant-time check that ``verifier`` produces ``challenge``; ``False`` when malformed."""
    if not _CODE_VERIFIER.fullmatch(verifier) or not _S256_CHALLENGE.fullmatch(challenge):
        return False
    expected = pkce_s256_challenge(verifier)
    return hmac.compare_digest(expected.encode("ascii"), challenge.encode("ascii"))


def is_valid_s256_challenge(value: str) -> bool:
    """True when ``value`` has the shape of an S256 code challenge."""
    return bool(_S256_CHALLENGE.fullmatch(value))


def session_digest(session_id: str) -> str:
    """Digest of a broker session id, safe to place in a ticket (the id itself is a bearer secret)."""
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def mfa_satisfied(authentication_methods: Iterable[str]) -> bool:
    """True when the upstream ``amr`` claim lists a second factor."""
    return any(method in MFA_AMR_VALUES for method in authentication_methods)
