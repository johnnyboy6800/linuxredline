"""User notification preferences and de-duplicated notification records."""

from __future__ import annotations

from typing import Any

from .db import Database, _now

DEFAULT_PREFERENCES: dict[str, Any] = {
    "process": True,
    "file": True,
    "network": True,
    "persistence": True,
    "yara": True,
    "dedupe_seconds": 300,
}


class NotificationService:
    """Create notifications only for enabled categories and collapse repeats.

    The database stores one row per dedupe key; repeated events increment
    ``occurrences`` and ``last_seen`` instead of flooding the history.
    """

    def __init__(self, database: Database, config) -> None:
        self.database = database
        self.config = config

    def preferences(self) -> dict[str, Any]:
        stored = self.config.get("notification_preferences") or {}
        preferences = dict(DEFAULT_PREFERENCES)
        if isinstance(stored, dict):
            preferences.update(stored)
        return preferences

    def notify(
        self,
        category: str,
        title: str,
        body: str = "",
        severity: str = "medium",
        dedupe_key: str | None = None,
        investigation_id: int | None = None,
    ) -> dict[str, Any] | None:
        preferences = self.preferences()
        if not bool(preferences.get(category, True)):
            return None
        key = dedupe_key or f"{category}:{title}"
        recent = self.database.find_recent_notification(key, int(preferences.get("dedupe_seconds", 300)))
        if recent is not None:
            self.database.update_notification(
                int(recent["id"]),
                occurrences=int(recent["occurrences"]) + 1,
                last_seen=_now(),
            )
            return {
                "id": int(recent["id"]),
                "occurrences": int(recent["occurrences"]) + 1,
                "deduplicated": True,
            }
        notification_id = self.database.create_notification(
            key,
            category,
            severity,
            title,
            body,
            investigation_id=investigation_id,
        )
        return {"id": notification_id, "occurrences": 1, "deduplicated": False}