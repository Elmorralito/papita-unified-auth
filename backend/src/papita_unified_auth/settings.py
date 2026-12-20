"""Runtime settings, read from environment variables only."""

from __future__ import annotations

from functools import lru_cache

from papita.core import PlatformSettings
from papita.core.settings import require_secret
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import SettingsConfigDict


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

    # Grant sync: the master secret every per-application webhook key is derived from. Unset
    # means the relay worker refuses to start; the API still records batches in the outbox.
    grant_sync_signing_secret: SecretStr | None = Field(default=None, repr=False)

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


@lru_cache(maxsize=1)
def get_settings() -> AppSettings:
    """Settings for the running process, loaded once."""
    return AppSettings()  # type: ignore[call-arg]  # required values come from the environment
