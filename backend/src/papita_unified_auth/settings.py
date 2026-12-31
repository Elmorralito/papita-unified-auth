"""Runtime settings, read from environment variables only."""

from __future__ import annotations

import json
from functools import lru_cache

from papita.core import PlatformSettings
from papita.core.settings import require_secret
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import SettingsConfigDict

from papita_unified_auth.domain.apps import parse_webhook_allowlist


class AppSettings(PlatformSettings):
    """Settings for Papita Unified Auth; every variable is prefixed with ``PUA_``."""

    model_config = SettingsConfigDict(env_prefix="PUA_", env_file=None, extra="ignore")

    service_name: str = Field(default="papita-unified-auth")
    host: str = "0.0.0.0"  # noqa: S104 - container listens on every interface; the pod network restricts it
    port: int = Field(default=8000, ge=1, le=65535)
    database_url: SecretStr
    redis_url: SecretStr
    session_secret: SecretStr

    # Single sign-on. Everything below stays unset until the broker is configured; the SSO
    # routes then answer 503 instead of starting a flow they cannot complete.
    broker_issuer: str | None = Field(default=None, description="https issuer claim of broker tokens")
    broker_callback_url: str | None = Field(default=None, description="https Cognito callback on this host")
    cognito_region: str | None = None
    cognito_user_pool_id: str | None = None
    cognito_client_id: str | None = None
    cognito_domain: str | None = Field(default=None, description="Hosted UI domain, without scheme")
    channel_private_key: SecretStr | None = Field(default=None, repr=False)
    app_identity_private_key: SecretStr | None = Field(default=None, repr=False)
    sso_session_idle_seconds: int = Field(default=3600, ge=300, le=86400)
    sso_session_absolute_seconds: int = Field(default=28800, ge=3600, le=604800)
    admin_session_idle_seconds: int = Field(default=900, ge=300, le=14400)
    admin_session_absolute_seconds: int = Field(default=7200, ge=900, le=43200)

    # Grant sync: the master secret every per-application webhook key is derived from. Unset
    # means the relay worker refuses to start; the API still records batches in the outbox.
    grant_sync_signing_secret: SecretStr | None = Field(default=None, repr=False)
    webhook_allowed_cidrs: tuple[str, ...] = Field(
        default=(),
        description="Operator-allowlisted CIDRs for private/Tailnet/LAN grant-sync webhooks",
    )
    webhook_allowed_suffixes: tuple[str, ...] = Field(
        default=(),
        description="Operator-allowlisted hostname suffixes (e.g. .svc.cluster.local) for webhooks",
    )

    @property
    def sso_configured(self) -> bool:
        """True when every value the single sign-on flow needs is present."""
        return all(
            (
                self.broker_issuer,
                self.broker_callback_url,
                self.cognito_region,
                self.cognito_user_pool_id,
                self.cognito_client_id,
                self.cognito_domain,
                self.channel_private_key,
                self.app_identity_private_key,
            )
        )

    @field_validator("session_secret")
    @classmethod
    def _session_secret(cls, value: SecretStr) -> SecretStr:
        """Refuse short, low-entropy or placeholder secrets."""
        return require_secret(value, name="session_secret")

    @field_validator("grant_sync_signing_secret")
    @classmethod
    def _grant_sync_secret(cls, value: SecretStr | None) -> SecretStr | None:
        """When present it must be a real secret; absent is allowed (the relay then cannot run)."""
        return None if value is None else require_secret(value, name="grant_sync_signing_secret")

    @field_validator("webhook_allowed_cidrs", "webhook_allowed_suffixes", mode="before")
    @classmethod
    def _split_csv_tuple(cls, value: object) -> object:
        """Accept comma-separated strings or JSON arrays in addition to Python sequences."""
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return ()
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                if not isinstance(parsed, list):
                    raise ValueError("allowlist JSON value must be a list of strings")
                return tuple(str(item).strip() for item in parsed if str(item).strip())
            return tuple(item.strip() for item in stripped.split(",") if item.strip())
        return value

    @model_validator(mode="after")
    def _validate_webhook_allowlist(self) -> AppSettings:
        """Fail fast at settings load when operator webhook allowlists are malformed."""
        parse_webhook_allowlist(
            cidrs=self.webhook_allowed_cidrs,
            suffixes=self.webhook_allowed_suffixes,
        )
        return self


@lru_cache(maxsize=1)
def get_settings() -> AppSettings:
    """Settings for the running process, loaded once."""
    return AppSettings()  # type: ignore[call-arg]  # required values come from the environment
