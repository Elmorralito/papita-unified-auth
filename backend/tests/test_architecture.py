from __future__ import annotations

from pathlib import Path

from papita.testing.architecture import assert_layer_imports
from papita.testing.routes import assert_unsafe_routes_use_dependency
from papita.web import idempotency_key

from papita_unified_auth.presentation.app import build_app
from papita_unified_auth.settings import AppSettings


def test_layers_depend_inward_only() -> None:
    assert_layer_imports(Path(__file__).parents[1] / "src" / "papita_unified_auth", "papita_unified_auth")


# Exempt: redeeming a single-use authorization code is not retry-safe by design. A replay
# fails with 401 and the code cannot be redeemed twice, so no idempotency key is needed.
IDEMPOTENCY_EXEMPT_ROUTES = ("/internal/v1/sso/token",)


def test_unsafe_routes_require_idempotency_key(settings: AppSettings) -> None:
    assert_unsafe_routes_use_dependency(build_app(settings), idempotency_key, allow=IDEMPOTENCY_EXEMPT_ROUTES)
