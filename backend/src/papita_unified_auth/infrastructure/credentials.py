"""Machine credential minting for registered applications."""

from __future__ import annotations

from papita.auth import api_tokens

from papita_unified_auth.application.app_admin_ports import CredentialMinterPort, MintedCredential
from papita_unified_auth.domain.apps import M2M_CREDENTIAL_PREFIX


class ApiTokenMinter(CredentialMinterPort):
    """Mints ``pua_`` credentials with 256 bits of randomness through the framework token helper.

    Only the SHA-256 digest and a short non-secret prefix are ever stored; the plaintext leaves this
    object once, in the response that created it.
    """

    def mint(self) -> MintedCredential:
        """A new credential."""
        token = api_tokens.generate(M2M_CREDENTIAL_PREFIX)
        return MintedCredential(plaintext=token.plaintext, prefix=token.prefix, token_hash=token.token_hash)
