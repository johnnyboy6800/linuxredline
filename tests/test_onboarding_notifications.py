"""First-run onboarding and notification preferences/deduplication."""

from __future__ import annotations

from pathlib import Path

from linuxredline.config import Config
from linuxredline.core.db import Database
from linuxredline.core.notifications import NotificationService
from linuxredline.core.onboarding import complete_onboarding, first_run_checks


def test_onboarding_persists_optional_configuration(tmp_path: Path) -> None:
    config = Config(tmp_path / "config.json")
    config.set("evidence_dir", str(tmp_path / "evidence"))
    config.set("report_dir", str(tmp_path / "reports"))
    result = complete_onboarding(
        config,
        tmp_path / "cases",
        ["/tmp", "/var/tmp"],
        3000,
        virustotal_key="",
        abuseipdb_key="",
        allow_external_lookup=False,
    )
    assert result["onboarding_completed"] is True
    assert Path(result["investigation_dir"]).is_dir()
    loaded = Config(tmp_path / "config.json")
    assert loaded.get("onboarding_completed") is True
    assert loaded.get("investigation_dir") == str(tmp_path / "cases")
    assert loaded.get("virustotal_api_key") == ""
    assert loaded.get("allow_external_lookup") is False


def test_first_run_checks_include_dependencies_and_directories(tmp_path: Path) -> None:
    config = Config(tmp_path / "config.json")
    checks = first_run_checks(config)
    names = {check["name"] for check in checks}
    assert {"PySide6", "psutil", "yara", "cryptography", "jinja2", "Configuration"} <= names
    assert all("detail" in check for check in checks)


def test_notification_deduplication_and_preferences(tmp_path) -> None:
    database = Database(tmp_path / "notifications.db")
    config = Config(tmp_path / "config.json")
    config.set(
        "notification_preferences",
        {"process": False, "yara": True, "dedupe_seconds": 60},
    )
    service = NotificationService(database, config)

    assert service.notify("process", "Processo suspeito", body="b") is None
    first = service.notify("yara", "YARA: test", body="arquivo", dedupe_key="yara:test")
    second = service.notify("yara", "YARA: test", body="arquivo", dedupe_key="yara:test")
    assert first is not None and first["deduplicated"] is False
    assert second is not None and second["deduplicated"] is True
    assert second["occurrences"] == 2
    rows = database.list_notifications()
    assert len(rows) == 1
    assert rows[0]["occurrences"] == 2
    assert database.clear_notifications() == 1
    assert database.list_notifications() == []
    database.close()