"""Cognito user-pool administration against a fake ``cognito-idp`` client."""

from __future__ import annotations

from typing import Any

import pytest
from botocore.exceptions import ClientError, ConnectTimeoutError

from papita_unified_auth.domain.errors import DirectoryUnavailableError
from papita_unified_auth.infrastructure.cognito_admin import (
    CognitoIdentityDirectory,
    build_cognito_directory,
)

POOL = "eu-west-1_Example"
SUB = "11111111-2222-3333-4444-555555555555"
REGION = "eu-west-1"


def _error(code: str, operation: str = "Op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "secret detail must not leak"}}, operation)


class FakeClient:
    """Records calls and answers like the Cognito admin API."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.errors: dict[str, Exception] = {}
        self.users: list[dict[str, Any]] = [
            {"Username": "pool-user-1", "Attributes": [{"Name": "sub", "Value": SUB}]}
        ]
        self.exists = False
        self.mfa_settings: list[str] = []
        self.mfa_options: list[dict[str, str]] = []
        self.preferred_mfa: str | None = None

    def _do(self, name: str, kwargs: dict[str, Any]) -> None:
        self.calls.append((name, kwargs))
        if name in self.errors:
            raise self.errors[name]

    def admin_create_user(self, **kwargs: Any) -> dict[str, Any]:
        self._do("admin_create_user", kwargs)
        if self.exists:
            raise _error("UsernameExistsException")
        return {
            "User": {
                "Attributes": [
                    {"Name": "sub", "Value": SUB},
                    {"Name": "email", "Value": "person@example.com"},
                ]
            }
        }

    def admin_get_user(self, **kwargs: Any) -> dict[str, Any]:
        self._do("admin_get_user", kwargs)
        return {
            "UserAttributes": [{"Name": "sub", "Value": SUB}],
            "UserMFASettingList": self.mfa_settings,
            "MFAOptions": self.mfa_options,
            "PreferredMfaSetting": self.preferred_mfa,
        }

    def list_users(self, **kwargs: Any) -> dict[str, Any]:
        self._do("list_users", kwargs)
        return {"Users": self.users}

    def admin_disable_user(self, **kwargs: Any) -> dict[str, Any]:
        self._do("admin_disable_user", kwargs)
        return {}

    def admin_enable_user(self, **kwargs: Any) -> dict[str, Any]:
        self._do("admin_enable_user", kwargs)
        return {}

    def admin_user_global_sign_out(self, **kwargs: Any) -> dict[str, Any]:
        self._do("admin_user_global_sign_out", kwargs)
        return {}


@pytest.fixture
def client() -> FakeClient:
    return FakeClient()


@pytest.fixture
def directory(client: FakeClient) -> CognitoIdentityDirectory:
    return CognitoIdentityDirectory(client, region=REGION, user_pool_id=POOL)


def _names(client: FakeClient) -> list[str]:
    return [name for name, _ in client.calls]


def test_inviting_creates_a_verified_user_and_returns_the_stable_subject(
    directory: CognitoIdentityDirectory, client: FakeClient
) -> None:
    identity = directory.invite_user(email="new@example.com", display_name="New Person")

    assert identity.subject == SUB and identity.email == "new@example.com"
    assert identity.issuer == f"https://cognito-idp.{REGION}.amazonaws.com/{POOL}"
    ((_, sent),) = client.calls
    assert sent["UserPoolId"] == POOL and sent["Username"] == "new@example.com"
    assert {"Name": "email_verified", "Value": "true"} in sent["UserAttributes"]
    assert sent["DesiredDeliveryMediums"] == ["EMAIL"]


def test_inviting_an_existing_user_resolves_them_instead_of_failing(
    directory: CognitoIdentityDirectory, client: FakeClient
) -> None:
    client.exists = True

    identity = directory.invite_user(email="new@example.com", display_name="New Person")

    assert identity.subject == SUB
    assert _names(client) == ["admin_create_user", "admin_get_user"]


@pytest.mark.parametrize(
    "code", ["TooManyRequestsException", "InvalidParameterException", "NotAuthorizedException"]
)
def test_other_directory_errors_surface_as_unavailable_without_leaking_detail(
    directory: CognitoIdentityDirectory, client: FakeClient, code: str
) -> None:
    client.errors["admin_create_user"] = _error(code)

    with pytest.raises(DirectoryUnavailableError) as raised:
        directory.invite_user(email="new@example.com", display_name="New Person")

    assert code in str(raised.value) and "secret detail" not in str(raised.value)


def test_network_level_failures_are_also_unavailable(
    directory: CognitoIdentityDirectory, client: FakeClient
) -> None:
    client.errors["admin_create_user"] = ConnectTimeoutError(endpoint_url="https://cognito.example.com")

    with pytest.raises(DirectoryUnavailableError):
        directory.invite_user(email="new@example.com", display_name="New Person")


def test_a_user_without_a_subject_is_rejected(
    directory: CognitoIdentityDirectory, client: FakeClient
) -> None:
    client.exists = True
    client.admin_get_user = lambda **kwargs: {"UserAttributes": []}  # type: ignore[method-assign]

    with pytest.raises(DirectoryUnavailableError):
        directory.invite_user(email="new@example.com", display_name="New Person")


def test_disable_resolves_the_username_by_subject_then_disables_and_signs_out(
    directory: CognitoIdentityDirectory, client: FakeClient
) -> None:
    directory.disable_user(subject=SUB)

    assert _names(client) == ["list_users", "admin_disable_user", "admin_user_global_sign_out"]
    assert client.calls[0][1]["Filter"] == f'sub = "{SUB}"'
    assert all(call[1]["Username"] == "pool-user-1" for call in client.calls[1:])


def test_disabling_a_user_already_gone_upstream_is_a_no_op(
    directory: CognitoIdentityDirectory, client: FakeClient
) -> None:
    client.users = []

    directory.disable_user(subject=SUB)
    directory.sign_out(subject=SUB)

    assert _names(client) == ["list_users", "list_users"]


def test_user_not_found_races_are_tolerated_but_other_errors_are_not(
    directory: CognitoIdentityDirectory, client: FakeClient
) -> None:
    client.errors["admin_disable_user"] = _error("UserNotFoundException")
    directory.disable_user(subject=SUB)

    client.errors["admin_disable_user"] = _error("InternalErrorException")
    with pytest.raises(DirectoryUnavailableError):
        directory.disable_user(subject=SUB)


def test_enabling_a_missing_user_is_an_error(directory: CognitoIdentityDirectory, client: FakeClient) -> None:
    client.users = []
    with pytest.raises(DirectoryUnavailableError):
        directory.enable_user(subject=SUB)

    client.users = [{"Username": "pool-user-1"}]
    directory.enable_user(subject=SUB)
    assert _names(client)[-1] == "admin_enable_user"


def test_sign_out_only_invalidates_tokens(directory: CognitoIdentityDirectory, client: FakeClient) -> None:
    directory.sign_out(subject=SUB)

    assert _names(client) == ["list_users", "admin_user_global_sign_out"]


@pytest.mark.parametrize("subject", ['x" or sub = "y', "short", "a" * 200, "with space-----", ""])
def test_a_malformed_stored_subject_never_reaches_the_filter(
    directory: CognitoIdentityDirectory, client: FakeClient, subject: str
) -> None:
    with pytest.raises(DirectoryUnavailableError):
        directory.disable_user(subject=subject)

    assert client.calls == []


def test_the_real_client_is_built_without_credentials_or_network() -> None:
    built = build_cognito_directory(region=REGION, user_pool_id=POOL)

    assert isinstance(built, CognitoIdentityDirectory)


def test_mfa_enrolled_reads_settings_or_options_and_handles_missing_users_or_outages(
    directory: CognitoIdentityDirectory, client: FakeClient
) -> None:
    assert directory.mfa_enrolled(subject=SUB) is False

    client.mfa_settings = ["SOFTWARE_TOKEN_MFA"]
    assert directory.mfa_enrolled(subject=SUB) is True

    client.mfa_settings = []
    client.preferred_mfa = "SMS_MFA"
    assert directory.mfa_enrolled(subject=SUB) is True

    client.users = []
    assert directory.mfa_enrolled(subject=SUB) is None

    client.users = [{"Username": "pool-user-1"}]
    client.errors["admin_get_user"] = _error("UserNotFoundException")
    assert directory.mfa_enrolled(subject=SUB) is None

    client.errors["admin_get_user"] = _error("TooManyRequestsException")
    with pytest.raises(DirectoryUnavailableError):
        directory.mfa_enrolled(subject=SUB)
