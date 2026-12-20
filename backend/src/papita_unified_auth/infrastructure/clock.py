"""System clock adapter."""

from __future__ import annotations

from datetime import UTC, datetime


class SystemClock:
    """``Clock`` backed by the system time."""

    def now(self) -> datetime:
        """Current timezone-aware UTC time."""
        return datetime.now(UTC)

    def now_iso(self) -> str:
        """Current UTC time in ISO 8601."""
        return self.now().isoformat()
