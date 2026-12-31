"""Application registration HTTP surface (``/api/v1/admin/apps``, vpn or lan only, operator + MFA session).

Registers applications, changes their settings, disables them, rotates their machine credential and
shows the manifests they published. Routers only validate, authorize and map; every unsafe route
requires an idempotency key. A credential appears in exactly one response (registration or rotation)
and is never readable afterwards: only its non-secret prefix is.
"""

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from fastapi import Path as PathParam
from papita.core.errors import ForbiddenError
from papita.web import IdempotencyKey, require_zones
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from papita_unified_auth.application.app_admin import (
    IssuedCredential,
    ManifestDiff,
    ManifestDocument,
    RoleChange,
)
from papita_unified_auth.application.app_admin_ports import AppRecord, ManifestHistoryItem
from papita_unified_auth.application.registry import Actor
from papita_unified_auth.infrastructure.wiring import AdminServices
from papita_unified_auth.presentation.admin_router import AdminDep
from papita_unified_auth.presentation.registry_router import (
    ActorDep,
    AppSlug,
    PlatformOperatorDep,
)

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}

Zone = Literal["public", "vpn", "lan"]
_Url = Annotated[str, Field(min_length=1, max_length=512)]

apps_router = APIRouter(
    prefix="/v1/admin",
    tags=["admin"],
    dependencies=[Depends(require_zones("vpn", "lan"))],
)


# --- models -----------------------------------------------------------------------------------


class AppCreateRequest(BaseModel):
    """A new application: who it is, where it is served and where sign-in may return to."""

    model_config = ConfigDict(extra="forbid")

    slug: Annotated[str, Field(min_length=1, max_length=63)]
    display_name: Annotated[str, Field(min_length=1, max_length=120)]
    allowed_zones: Annotated[list[Zone], Field(min_length=1, max_length=3)]
    require_mfa_zones: Annotated[list[Zone], Field(max_length=3)] = Field(default_factory=list)
    public_origin: _Url | None = None
    vpn_origin: _Url | None = None
    lan_origin: _Url | None = None
    callback_uris: Annotated[list[_Url], Field(max_length=10)] = Field(default_factory=list)
    sync_webhook_url: _Url | None = None


class AppUpdateRequest(BaseModel):
    """Change settings. Only the fields present are changed; ``null`` clears an origin or the webhook."""

    model_config = ConfigDict(extra="forbid")

    display_name: Annotated[str, Field(min_length=1, max_length=120)] | None = None
    allowed_zones: Annotated[list[Zone], Field(min_length=1, max_length=3)] | None = None
    require_mfa_zones: Annotated[list[Zone], Field(max_length=3)] | None = None
    public_origin: _Url | None = None
    vpn_origin: _Url | None = None
    lan_origin: _Url | None = None
    callback_uris: Annotated[list[_Url], Field(max_length=10)] | None = None
    sync_webhook_url: _Url | None = None


class AppStatusRequest(BaseModel):
    """Disable an application or enable it again."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "disabled"]


class AppResponse(BaseModel):
    """A registered application. The credential is never part of it, only its visible prefix."""

    app_id: str
    slug: str
    display_name: str
    status: str
    allowed_zones: list[str]
    require_mfa_zones: list[str]
    public_origin: str | None
    vpn_origin: str | None
    lan_origin: str | None
    callback_uris: list[str]
    sync_webhook_url: str | None
    credential_prefix: str
    active_manifest_version: int | None


class AppCredentialResponse(AppResponse):
    """An application together with its new credential, shown this once."""

    credential: str


class AppList(BaseModel):
    """Every registered application, ordered by slug."""

    items: list[AppResponse]


class ManifestVersionResponse(BaseModel):
    """One stored manifest version."""

    version_number: int
    manifest_sha256: str
    schema_version: str
    created_at: AwareDatetime | None
    active: bool


class ManifestHistoryResponse(BaseModel):
    """Stored manifest versions, oldest first."""

    items: list[ManifestVersionResponse]


class ManifestDocumentResponse(BaseModel):
    """A stored manifest version with its payload, which the console renders without app-specific code."""

    version_number: int
    manifest_sha256: str
    active: bool
    manifest: dict[str, Any]


class RoleChangeResponse(BaseModel):
    """A built-in role whose permissions differ between two versions."""

    role_code: str
    added_permissions: list[str]
    removed_permissions: list[str]


class ManifestDiffResponse(BaseModel):
    """What changed between two manifest versions."""

    from_version: int
    to_version: int
    added_permissions: list[str]
    removed_permissions: list[str]
    added_roles: list[str]
    removed_roles: list[str]
    changed_roles: list[RoleChangeResponse]
    added_scope_types: list[str]
    removed_scope_types: list[str]


def _app_fields(record: AppRecord) -> dict[str, Any]:
    """Response fields of an application; the credential is not among them."""
    config = record.config
    return {
        "app_id": str(record.app_id),
        "slug": record.slug,
        "display_name": config.display_name,
        "status": record.status,
        "allowed_zones": sorted(config.allowed_zones),
        "require_mfa_zones": sorted(config.require_mfa_zones),
        "public_origin": config.origins.get("public"),
        "vpn_origin": config.origins.get("vpn"),
        "lan_origin": config.origins.get("lan"),
        "callback_uris": list(config.callback_uris),
        "sync_webhook_url": config.sync_webhook_url,
        "credential_prefix": record.credential_prefix,
        "active_manifest_version": record.active_manifest_version,
    }


def _app_response(record: AppRecord) -> AppResponse:
    """Map an application record to its response."""
    return AppResponse(**_app_fields(record))


def _credential_response(issued: IssuedCredential) -> AppCredentialResponse:
    """Map a freshly issued credential and its application to the one-time response."""
    return AppCredentialResponse(**_app_fields(issued.app), credential=issued.credential)


def _version_response(item: ManifestHistoryItem) -> ManifestVersionResponse:
    """Map a stored manifest version to its response."""
    return ManifestVersionResponse(
        version_number=item.version_number,
        manifest_sha256=item.manifest_sha256,
        schema_version=item.schema_version,
        created_at=item.created_at,
        active=item.active,
    )


def _role_change(change: RoleChange) -> RoleChangeResponse:
    """Map a changed built-in role to its response."""
    return RoleChangeResponse(
        role_code=change.role_code,
        added_permissions=list(change.added_permissions),
        removed_permissions=list(change.removed_permissions),
    )


def _diff_response(diff: ManifestDiff) -> ManifestDiffResponse:
    """Map a manifest diff to its response."""
    return ManifestDiffResponse(
        from_version=diff.from_version,
        to_version=diff.to_version,
        added_permissions=list(diff.added_permissions),
        removed_permissions=list(diff.removed_permissions),
        added_roles=list(diff.added_roles),
        removed_roles=list(diff.removed_roles),
        changed_roles=[_role_change(change) for change in diff.changed_roles],
        added_scope_types=list(diff.added_scope_types),
        removed_scope_types=list(diff.removed_scope_types),
    )


# --- routes -----------------------------------------------------------------------------------


@apps_router.get("/apps", response_model=AppList)
def list_apps(_actor: PlatformOperatorDep, admin: AdminDep, response: Response) -> AppList:
    """Every registered application, disabled ones included."""
    response.headers.update(_NO_STORE)
    return AppList(items=[_app_response(record) for record in admin.read_apps.all()])


@apps_router.post("/apps", response_model=AppCredentialResponse, status_code=201)
def register_app(
    body: AppCreateRequest,
    actor: PlatformOperatorDep,
    admin: AdminDep,
    response: Response,
    _idempotency_key: IdempotencyKey,
) -> AppCredentialResponse:
    """Register an application. The credential in the response is not retrievable later; store it now."""
    response.headers.update(_NO_STORE)
    issued = admin.register_app.execute(
        slug=body.slug,
        display_name=body.display_name,
        allowed_zones=list(body.allowed_zones),
        require_mfa_zones=list(body.require_mfa_zones),
        origins={"public": body.public_origin, "vpn": body.vpn_origin, "lan": body.lan_origin},
        callback_uris=list(body.callback_uris),
        sync_webhook_url=body.sync_webhook_url,
        actor=actor,
    )
    return _credential_response(issued)


@apps_router.get("/apps/{app_slug}", response_model=AppResponse)
def get_app(
    app_slug: AppSlug, _actor: PlatformOperatorDep, admin: AdminDep, response: Response
) -> AppResponse:
    """One application."""
    response.headers.update(_NO_STORE)
    return _app_response(admin.read_apps.one(app_slug))


@apps_router.patch("/apps/{app_slug}", response_model=AppResponse)
def update_app(
    app_slug: AppSlug,
    body: AppUpdateRequest,
    actor: PlatformOperatorDep,
    admin: AdminDep,
    response: Response,
    _idempotency_key: IdempotencyKey,
) -> AppResponse:
    """Change settings; the whole result is validated, so a bad combination changes nothing."""
    response.headers.update(_NO_STORE)
    changes = {name: getattr(body, name) for name in body.model_fields_set}
    return _app_response(admin.update_app.execute(slug=app_slug, changes=changes, actor=actor))


@apps_router.put("/apps/{app_slug}/status", response_model=AppResponse)
def set_app_status(
    app_slug: AppSlug,
    body: AppStatusRequest,
    actor: PlatformOperatorDep,
    admin: AdminDep,
    response: Response,
    _idempotency_key: IdempotencyKey,
) -> AppResponse:
    """Disable or re-enable an application; tickets already issued live out their short lifetime."""
    response.headers.update(_NO_STORE)
    return _app_response(admin.set_app_status.execute(slug=app_slug, status=body.status, actor=actor))


@apps_router.post("/apps/{app_slug}/credential/rotate", response_model=AppCredentialResponse)
def rotate_credential(
    app_slug: AppSlug,
    actor: PlatformOperatorDep,
    admin: AdminDep,
    response: Response,
    _idempotency_key: IdempotencyKey,
) -> AppCredentialResponse:
    """Replace the credential. The old one stops working immediately; the new one is shown once."""
    response.headers.update(_NO_STORE)
    return _credential_response(admin.rotate_credential.execute(slug=app_slug, actor=actor))


def _require_manifest_access(actor: Actor, admin: AdminServices, app_slug: str) -> None:
    """Allow platform operators everywhere; restrict ``tenant_admin`` to subscribed apps."""
    if actor.is_platform_operator:
        return
    for tenant_id in sorted(actor.administered_tenant_ids):
        if any(sub.app_slug == app_slug for sub in admin.read_subscriptions.all(tenant_id)):
            return
    raise ForbiddenError("not authorized to inspect this application's manifest", code="ADMIN_FORBIDDEN")


@apps_router.get("/apps/{app_slug}/manifests", response_model=ManifestHistoryResponse)
def list_manifests(
    app_slug: AppSlug, actor: ActorDep, admin: AdminDep, response: Response
) -> ManifestHistoryResponse:
    """Manifest versions the application published, oldest first."""
    _require_manifest_access(actor, admin, app_slug)
    response.headers.update(_NO_STORE)
    return ManifestHistoryResponse(
        items=[_version_response(item) for item in admin.read_manifests.history(app_slug)]
    )


@apps_router.get("/apps/{app_slug}/manifests/diff", response_model=ManifestDiffResponse)
def diff_manifests(  # noqa: PLR0913, PLR0917 - path, query and dependency args of one route
    app_slug: AppSlug,
    actor: ActorDep,
    admin: AdminDep,
    response: Response,
    from_version: Annotated[int, Query(ge=1)],
    to_version: Annotated[int, Query(ge=1)],
) -> ManifestDiffResponse:
    """Permissions, built-in roles and scope types that differ between two versions."""
    _require_manifest_access(actor, admin, app_slug)
    response.headers.update(_NO_STORE)
    return _diff_response(
        admin.read_manifests.diff(app_slug, from_version=from_version, to_version=to_version)
    )


def _document_response(document: ManifestDocument) -> ManifestDocumentResponse:
    """Map a stored manifest version with its payload to its response."""
    return ManifestDocumentResponse(
        version_number=document.version_number,
        manifest_sha256=document.manifest_sha256,
        active=document.active,
        manifest=dict(document.manifest),
    )


@apps_router.get("/apps/{app_slug}/manifest", response_model=ManifestDocumentResponse)
def get_active_manifest(
    app_slug: AppSlug, actor: ActorDep, admin: AdminDep, response: Response
) -> ManifestDocumentResponse:
    """The manifest currently in force: modules, permissions, roles and scope types."""
    _require_manifest_access(actor, admin, app_slug)
    response.headers.update(_NO_STORE)
    return _document_response(admin.read_manifests.document(app_slug))


@apps_router.get("/apps/{app_slug}/manifests/{version_number}", response_model=ManifestDocumentResponse)
def get_manifest_version(
    app_slug: AppSlug,
    version_number: Annotated[int, PathParam(ge=1)],
    actor: ActorDep,
    admin: AdminDep,
    response: Response,
) -> ManifestDocumentResponse:
    """One stored manifest version with its payload."""
    _require_manifest_access(actor, admin, app_slug)
    response.headers.update(_NO_STORE)
    return _document_response(admin.read_manifests.document(app_slug, version_number))
