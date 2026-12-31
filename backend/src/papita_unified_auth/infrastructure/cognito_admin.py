"""AWS Cognito user-pool administration (:class:`IdentityDirectoryPort`).

The hub never stores passwords. Inviting a person creates the Cognito user (Cognito emails a
temporary password); the broker links the returned ``sub`` to a principal. Every call is bounded by
short timeouts and a few retries, and failures surface as :class:`DirectoryUnavailableError` with the
AWS error code only, never the request or the person's attributes.

The service needs these actions on the user pool and nothing else: ``cognito-idp:AdminCreateUser``,
``AdminGetUser``, ``AdminDisableUser``, ``AdminEnableUser``, ``AdminUserGlobalSignOut`` and
``ListUsers``. The pool is expected to use the email address as the sign-in name.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import botocore.session
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from papita_unified_auth.application.ports import IdentityDirectoryPort, ProvisionedIdentity
from papita_unified_auth.domain.errors import DirectoryUnavailableError

logger = logging.getLogger(__name__)

_SUBJECT_RE = re.compile(r"^[A-Za-z0-9-]{8,128}$")
_USER_NOT_FOUND = "UserNotFoundException"
_USERNAME_EXISTS = "UsernameExistsException"

_CLIENT_CONFIG = Config(
    connect_timeout=3,
    read_timeout=5,
    retries={"max_attempts": 3, "mode": "standard"},
)


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def _attribute(attributes: list[dict[str, str]], name: str) -> str | None:
    for attribute in attributes:
        if attribute.get("Name") == name:
            return attribute.get("Value")
    return None


class CognitoIdentityDirectory(IdentityDirectoryPort):
    """Invite, disable, enable and sign out users of one Cognito user pool."""

    def __init__(self, client: Any, *, region: str, user_pool_id: str) -> None:
        self._client = client
        self._pool = user_pool_id
        self._issuer = f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}"

    def invite_user(self, *, email: str, display_name: str) -> ProvisionedIdentity:
        """Create the user, or resolve the existing one so a retried invitation is harmless."""
        try:
            created = self._client.admin_create_user(
                UserPoolId=self._pool,
                Username=email,
                UserAttributes=[
                    {"Name": "email", "Value": email},
                    {"Name": "email_verified", "Value": "true"},
                    {"Name": "name", "Value": display_name},
                ],
                DesiredDeliveryMediums=["EMAIL"],
            )
            attributes = created.get("User", {}).get("Attributes", [])
        except ClientError as exc:
            if _error_code(exc) != _USERNAME_EXISTS:
                raise self._failure("AdminCreateUser", exc) from exc
            attributes = self._existing_attributes(email)
        except BotoCoreError as exc:
            raise self._failure("AdminCreateUser", exc) from exc
        subject = _attribute(attributes, "sub")
        if subject is None or not _SUBJECT_RE.fullmatch(subject):
            raise DirectoryUnavailableError("the directory returned no usable subject")
        return ProvisionedIdentity(issuer=self._issuer, subject=subject, email=email)

    def disable_user(self, *, subject: str) -> None:
        """Disable the user and invalidate their tokens; a user already gone upstream is fine."""
        username = self._username(subject)
        if username is None:
            logger.warning("upstream user missing during disable")
            return
        self._call("AdminDisableUser", self._client.admin_disable_user, Username=username)
        self._call("AdminUserGlobalSignOut", self._client.admin_user_global_sign_out, Username=username)

    def enable_user(self, *, subject: str) -> None:
        """Re-enable the user; unlike disabling, a missing upstream user is an error."""
        username = self._username(subject)
        if username is None:
            raise DirectoryUnavailableError("the upstream user does not exist")
        self._call("AdminEnableUser", self._client.admin_enable_user, Username=username)

    def sign_out(self, *, subject: str) -> None:
        """Invalidate every refresh and access token of the user."""
        username = self._username(subject)
        if username is None:
            return
        self._call("AdminUserGlobalSignOut", self._client.admin_user_global_sign_out, Username=username)

    def mfa_enrolled(self, *, subject: str) -> bool | None:
        """Inspect Cognito second-factor enrollment without logging upstream subjects or user attributes."""
        username = self._username(subject)
        if username is None:
            return None
        try:
            response = self._client.admin_get_user(UserPoolId=self._pool, Username=username)
        except ClientError as exc:
            if _error_code(exc) == _USER_NOT_FOUND:
                return None
            raise self._failure("AdminGetUser", exc) from exc
        except BotoCoreError as exc:
            raise self._failure("AdminGetUser", exc) from exc
        settings = response.get("UserMFASettingList") or []
        options = response.get("MFAOptions") or []
        preferred = response.get("PreferredMfaSetting")
        return bool(settings or options or preferred)

    def _existing_attributes(self, email: str) -> list[dict[str, str]]:
        try:
            response = self._client.admin_get_user(UserPoolId=self._pool, Username=email)
        except (ClientError, BotoCoreError) as exc:
            raise self._failure("AdminGetUser", exc) from exc
        return list(response.get("UserAttributes", []))

    def _username(self, subject: str) -> str | None:
        """Resolve the pool username of a ``sub`` (they differ unless the pool uses email sign-in)."""
        if not _SUBJECT_RE.fullmatch(subject):
            raise DirectoryUnavailableError("the stored upstream subject is malformed")
        try:
            response = self._client.list_users(UserPoolId=self._pool, Filter=f'sub = "{subject}"', Limit=1)
        except (ClientError, BotoCoreError) as exc:
            raise self._failure("ListUsers", exc) from exc
        users = response.get("Users", [])
        return None if not users else str(users[0]["Username"])

    def _call(self, operation: str, method: Any, **kwargs: Any) -> None:
        try:
            method(UserPoolId=self._pool, **kwargs)
        except ClientError as exc:
            if _error_code(exc) == _USER_NOT_FOUND:
                return
            raise self._failure(operation, exc) from exc
        except BotoCoreError as exc:
            raise self._failure(operation, exc) from exc

    @staticmethod
    def _failure(operation: str, exc: ClientError | BotoCoreError) -> DirectoryUnavailableError:
        code = _error_code(exc) if isinstance(exc, ClientError) else type(exc).__name__
        logger.warning("identity directory call failed", extra={"operation": operation, "code": code})
        return DirectoryUnavailableError(f"{operation} failed ({code})")


def build_cognito_directory(*, region: str, user_pool_id: str) -> CognitoIdentityDirectory:
    """Build the directory with the default AWS credential chain (instance or workload role)."""
    client = botocore.session.get_session().create_client(
        "cognito-idp", region_name=region, config=_CLIENT_CONFIG
    )
    return CognitoIdentityDirectory(client, region=region, user_pool_id=user_pool_id)
