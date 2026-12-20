"""AWS Cognito as the upstream AuthN provider (hosted UI OIDC, authorization code + PKCE).

Cognito proves *who* signs in; the broker then applies its own zone and MFA policy. The
provider endpoints are derived from the user pool settings and are never fetched from the
network at start-up. Cognito issues only ID tokens to this public client (no client secret).
"""

from __future__ import annotations

from typing import Any

import httpx
from papita.auth.errors import IdentityRejectedError
from papita.auth.oidc import OidcIdTokenVerifier, OidcProviderConfig
from papita.core.errors import ServiceUnavailableError

from papita_unified_auth.application.ports import UpstreamIdentity, UpstreamOidcPort
from papita_unified_auth.domain.errors import UpstreamAuthenticationFailedError
from papita_unified_auth.domain.sso import mfa_satisfied

_HTTP_TIMEOUT_SECONDS = 5.0


def cognito_provider_config(
    *,
    region: str,
    user_pool_id: str,
    client_id: str,
    domain: str,
    redirect_uri: str,
) -> OidcProviderConfig:
    """OIDC configuration for a Cognito user pool and its hosted UI domain."""
    issuer = f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}"
    return OidcProviderConfig(
        issuer=issuer,
        client_id=client_id,
        authorization_endpoint=f"https://{domain}/oauth2/authorize",
        token_endpoint=f"https://{domain}/oauth2/token",
        jwks_uri=f"{issuer}/.well-known/jwks.json",
        redirect_uri=redirect_uri,
        scopes=("openid", "email"),
        algorithms=("RS256",),
    )


class CognitoUpstreamOidc(UpstreamOidcPort):
    """Cognito hosted-UI OIDC client implementing :class:`UpstreamOidcPort`."""

    def __init__(
        self,
        provider: OidcProviderConfig,
        verifier: OidcIdTokenVerifier,
        *,
        http: httpx.Client | None = None,
    ) -> None:
        self._provider = provider
        self._verifier = verifier
        self._http = http or httpx.Client(timeout=_HTTP_TIMEOUT_SECONDS)

    def authorization_url(self, *, state: str, nonce: str, code_challenge: str) -> str:
        """Hosted-UI authorize URL with the broker's PKCE challenge, state and nonce."""
        return self._provider.authorization_url(state=state, nonce=nonce, code_challenge=code_challenge)

    def exchange_code(self, *, code: str, code_verifier: str) -> str:
        """Redeem an upstream code (PKCE) and return the raw ID token."""
        try:
            response = self._http.post(
                self._provider.token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "client_id": self._provider.client_id,
                    "code": code,
                    "redirect_uri": self._provider.redirect_uri,
                    "code_verifier": code_verifier,
                },
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise ServiceUnavailableError() from exc
        if response.status_code >= 500:
            raise ServiceUnavailableError()
        if response.status_code != 200:
            raise UpstreamAuthenticationFailedError("the upstream code exchange was rejected")
        try:
            body: Any = response.json()
        except ValueError as exc:
            raise UpstreamAuthenticationFailedError("the upstream token response is malformed") from exc
        id_token = body.get("id_token") if isinstance(body, dict) else None
        if not isinstance(id_token, str) or not id_token:
            raise UpstreamAuthenticationFailedError("the upstream response carries no ID token")
        return id_token

    def verify_id_token(self, id_token: str, *, nonce: str) -> UpstreamIdentity:
        """Verify the ID token (signature, issuer, audience, nonce, ``token_use=id``)."""
        try:
            identity = self._verifier.verify(id_token, nonce=nonce)
        except IdentityRejectedError as exc:
            raise UpstreamAuthenticationFailedError("the upstream ID token failed verification") from exc
        amr = identity.claims.get("amr")
        methods = [str(item) for item in amr] if isinstance(amr, list) else []
        return UpstreamIdentity(
            issuer=identity.issuer,
            subject=identity.subject,
            mfa_verified=mfa_satisfied(methods),
        )


def build_cognito_upstream(
    *,
    region: str,
    user_pool_id: str,
    client_id: str,
    domain: str,
    redirect_uri: str,
) -> CognitoUpstreamOidc:
    """Assemble the Cognito upstream from configuration; performs no network I/O."""
    provider = cognito_provider_config(
        region=region,
        user_pool_id=user_pool_id,
        client_id=client_id,
        domain=domain,
        redirect_uri=redirect_uri,
    )
    verifier = provider.id_token_verifier(
        expected_claims={"token_use": "id"},
        require_email_verified=True,
    )
    return CognitoUpstreamOidc(provider, verifier)
