from __future__ import annotations

from pathlib import Path

from papita.testing.architecture import assert_layer_imports
from papita.testing.routes import assert_unsafe_routes_use_dependency
from papita.web import idempotency_key

from papita_unified_auth.presentation.app import build_app
from papita_unified_auth.settings import AppSettings


def test_layers_depend_inward_only() -> None:
    assert_layer_imports(Path(__file__).parents[1] / "src" / "papita_unified_auth", "papita_unified_auth")


def test_unsafe_routes_require_idempotency_key(settings: AppSettings) -> None:
    assert_unsafe_routes_use_dependency(build_app(settings), idempotency_key)
