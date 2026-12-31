"""Redis adapters for single sign-on state.

Login transactions, authorization codes and broker sessions are bearer-equivalent, so their
keys are digests of the secret value and the stored payloads never hold the raw session id.
Every Redis failure raises :class:`~papita.core.errors.ServiceUnavailableError`: a flow is
never completed on an unknown store state.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Mapping
from typing import Any
from uuid import UUID

from papita.core.errors import ServiceUnavailableError
from papita.redis.keys import KeyBuilder, digest_segment
from papita.redis.sessions import RedisSessionStore
from redis.exceptions import RedisError

from papita_unified_auth.application.ports import (
    AuthzCodeStorePort,
    BreakGlassTicket,
    BreakGlassTicketStorePort,
    BrokerSessionPort,
    BrokerSessionRecord,
    IssuedAuthzCode,
    LoginTransaction,
    LoginTransactionStorePort,
)
from papita_unified_auth.domain.zones import parse_zone

LOGIN_TRANSACTION_TTL_SECONDS = 600
AUTHZ_CODE_TTL_SECONDS = 60
MIN_BREAK_GLASS_TTL_SECONDS = 60
MAX_BREAK_GLASS_TTL_SECONDS = 900
DEFAULT_BREAK_GLASS_TTL_SECONDS = 300
_MIN_TOKEN_LENGTH = 16
_MAX_TOKEN_LENGTH = 512


def _dumps(payload: Mapping[str, Any]) -> str:
    return json.dumps(dict(payload), separators=(",", ":"), ensure_ascii=False)


class RedisLoginTransactionStore(LoginTransactionStorePort):
    """Single-use login transactions keyed by the upstream ``state``."""

    def __init__(
        self,
        client: Any,
        keys: KeyBuilder,
        *,
        ttl_seconds: int = LOGIN_TRANSACTION_TTL_SECONDS,
    ) -> None:
        self._client = client
        self._keys = keys
        self._ttl = ttl_seconds

    def _key(self, state: str) -> str:
        return self._keys.build("sso", "tx", digest_segment(state))

    def issue(self, transaction: LoginTransaction) -> str:
        """Persist ``transaction`` for the TTL and return the opaque state."""
        state = secrets.token_urlsafe(32)
        payload = _dumps(
            {
                "app_slug": transaction.app_slug,
                "tenant_id": str(transaction.tenant_id),
                "client_redirect_uri": transaction.client_redirect_uri,
                "client_state": transaction.client_state,
                "client_code_challenge": transaction.client_code_challenge,
                "zone": transaction.zone,
                "upstream_nonce": transaction.upstream_nonce,
                "upstream_code_verifier": transaction.upstream_code_verifier,
                "purpose": transaction.purpose,
            }
        )
        try:
            stored = self._client.set(self._key(state), payload, ex=self._ttl, nx=True)
        except RedisError as exc:
            raise ServiceUnavailableError() from exc
        if not stored:
            raise ServiceUnavailableError()
        return state

    def consume(self, state: str) -> LoginTransaction | None:
        """Atomically read and delete the transaction; ``None`` when absent, expired or malformed."""
        if not isinstance(state, str) or not _MIN_TOKEN_LENGTH <= len(state) <= _MAX_TOKEN_LENGTH:
            return None
        try:
            raw = self._client.getdel(self._key(state))
        except RedisError as exc:
            raise ServiceUnavailableError() from exc
        if raw is None:
            return None
        try:
            data = json.loads(raw)
            return LoginTransaction(
                app_slug=str(data["app_slug"]),
                tenant_id=UUID(data["tenant_id"]),
                client_redirect_uri=str(data["client_redirect_uri"]),
                client_state=str(data["client_state"]),
                client_code_challenge=str(data["client_code_challenge"]),
                zone=parse_zone(data["zone"]),
                upstream_nonce=str(data["upstream_nonce"]),
                upstream_code_verifier=str(data["upstream_code_verifier"]),
                purpose=str(data.get("purpose", "app")),
            )
        except (KeyError, TypeError, ValueError):
            return None


class RedisAuthzCodeStore(AuthzCodeStorePort):
    """Single-use broker authorization codes (``GETDEL`` makes redemption atomic)."""

    def __init__(self, client: Any, keys: KeyBuilder, *, ttl_seconds: int = AUTHZ_CODE_TTL_SECONDS) -> None:
        self._client = client
        self._keys = keys
        self._ttl = ttl_seconds

    def _key(self, code: str) -> str:
        return self._keys.build("sso", "code", digest_segment(code))

    def issue(self, record: IssuedAuthzCode) -> str:
        """Persist ``record`` for the TTL and return the opaque code."""
        code = secrets.token_urlsafe(32)
        payload = _dumps(
            {
                "principal_id": str(record.principal_id),
                "broker_session_id": record.broker_session_id,
                "app_slug": record.app_slug,
                "tenant_id": str(record.tenant_id),
                "code_challenge_s256": record.code_challenge_s256,
                "verified_zone": record.verified_zone,
                "mfa_verified": record.mfa_verified,
            }
        )
        try:
            stored = self._client.set(self._key(code), payload, ex=self._ttl, nx=True)
        except RedisError as exc:
            raise ServiceUnavailableError() from exc
        if not stored:
            raise ServiceUnavailableError()
        return code

    def consume_once(self, code: str) -> IssuedAuthzCode | None:
        """Atomically read and delete ``code``; ``None`` when absent, replayed or malformed."""
        if not isinstance(code, str) or not _MIN_TOKEN_LENGTH <= len(code) <= _MAX_TOKEN_LENGTH:
            return None
        try:
            raw = self._client.getdel(self._key(code))
        except RedisError as exc:
            raise ServiceUnavailableError() from exc
        if raw is None:
            return None
        try:
            data = json.loads(raw)
            return IssuedAuthzCode(
                principal_id=UUID(data["principal_id"]),
                broker_session_id=str(data["broker_session_id"]),
                app_slug=str(data["app_slug"]),
                tenant_id=UUID(data["tenant_id"]),
                code_challenge_s256=str(data["code_challenge_s256"]),
                verified_zone=parse_zone(data["verified_zone"]),
                mfa_verified=bool(data["mfa_verified"]),
            )
        except (KeyError, TypeError, ValueError):
            return None


class RedisBreakGlassTicketStore(BreakGlassTicketStorePort):
    """Single-use LAN break-glass recovery tickets stored as SHA-256 digests in Redis."""

    def __init__(self, client: Any, keys: KeyBuilder) -> None:
        self._client = client
        self._keys = keys

    def _key(self, ticket: str) -> str:
        return self._keys.build("admin", "breakglass", digest_segment(ticket))

    def issue(self, *, principal_id: UUID, ttl_seconds: int = DEFAULT_BREAK_GLASS_TTL_SECONDS) -> str:
        """Persist a single-use break-glass ticket for ``principal_id`` and return the raw token."""
        if not MIN_BREAK_GLASS_TTL_SECONDS <= ttl_seconds <= MAX_BREAK_GLASS_TTL_SECONDS:
            raise ValueError(
                f"break-glass TTL must be between {MIN_BREAK_GLASS_TTL_SECONDS} and "
                f"{MAX_BREAK_GLASS_TTL_SECONDS} seconds"
            )
        ticket = secrets.token_urlsafe(32)
        payload = _dumps({"principal_id": str(principal_id)})
        try:
            stored = self._client.set(self._key(ticket), payload, ex=ttl_seconds, nx=True)
        except RedisError as exc:
            raise ServiceUnavailableError() from exc
        if not stored:
            raise ServiceUnavailableError()
        return ticket

    def consume_once(self, ticket: str) -> BreakGlassTicket | None:
        """Atomically read and delete ``ticket``; ``None`` when absent, expired or malformed."""
        if not isinstance(ticket, str) or not _MIN_TOKEN_LENGTH <= len(ticket) <= _MAX_TOKEN_LENGTH:
            return None
        try:
            raw = self._client.getdel(self._key(ticket))
        except RedisError as exc:
            raise ServiceUnavailableError() from exc
        if raw is None:
            return None
        try:
            data = json.loads(raw)
            return BreakGlassTicket(principal_id=UUID(str(data["principal_id"])))
        except (KeyError, TypeError, ValueError):
            return None


class RedisBrokerSessionStore(BrokerSessionPort):
    """Broker and admin console sessions on top of :class:`papita.redis.sessions.RedisSessionStore`."""

    def __init__(
        self,
        store: RedisSessionStore,
        *,
        admin_store: RedisSessionStore | None = None,
    ) -> None:
        self._store = store
        self._admin_store = admin_store

    def create(
        self,
        *,
        principal_id: UUID,
        tenant_id: UUID,
        mfa_verified: bool,
        admin_session: bool = False,
    ) -> str:
        """Start an application or admin session with its configured idle and absolute lifetimes."""
        target = self._admin_store if (admin_session and self._admin_store is not None) else self._store
        metadata: dict[str, Any] = {"mfa": bool(mfa_verified)}
        if admin_session:
            metadata["admin"] = True
        return target.create(str(principal_id), str(tenant_id), metadata)

    def get_active(self, session_id: str) -> BrokerSessionRecord | None:
        """Validate the session across the admin and SSO stores and slide its idle deadline."""
        record = None
        if self._admin_store is not None:
            record = self._admin_store.touch(session_id)
        if record is None:
            record = self._store.touch(session_id)
        if record is None:
            return None
        try:
            principal_id = UUID(record.principal_id)
            tenant_id = UUID(record.tenant_id)
        except ValueError:
            return None
        return BrokerSessionRecord(
            session_id=session_id,
            principal_id=principal_id,
            tenant_id=tenant_id,
            mfa_verified=bool(record.metadata.get("mfa", False)),
            admin_session=bool(record.metadata.get("admin", False)),
        )

    def revoke(self, session_id: str) -> bool:
        """End the session in whichever store holds it; ``True`` when it existed."""
        removed_admin = self._admin_store.revoke(session_id) if self._admin_store is not None else False
        removed_sso = self._store.revoke(session_id)
        return removed_admin or removed_sso

    def revoke_all(self, principal_id: UUID) -> int:
        """End every SSO and admin session of the principal; raises when Redis is unavailable."""
        total = self._store.revoke_all(str(principal_id))
        if self._admin_store is not None:
            total += self._admin_store.revoke_all(str(principal_id))
        return total
