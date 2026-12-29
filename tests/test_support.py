"""Configuration, reports, database errors and filesystem error handling."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from linuxredline.config import Config
from linuxredline.core.processes import hash_file
from linuxredline.core.reports import write_report


def test_config_roundtrip_and_override_is_not_persisted(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    config = Config(path)
    config.set("analyst", "Ana Analyst")
    config.set("monitor_dirs", ["/tmp", "/var/tmp"])
    config.save()
    assert path.stat().st_mode & 0o777 == 0o600

    loaded = Config(path)
    assert loaded.get("analyst") == "Ana Analyst"
    assert loaded.get("monitor_dirs") == ["/tmp", "/var/tmp"]

    config.override("analyst", "Temporary")
    assert Config(path).get("analyst") == "Ana Analyst"


def test_config_tolerates_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text("{not json", encoding="utf-8")
    config = Config(path)
    assert config.get("analyst") == ""


def test_config_hardens_existing_permissions(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o644)
    Config(path)
    assert path.stat().st_mode & 0o777 == 0o600


def test_database_rejects_empty_investigation_name(db) -> None:
    with pytest.raises(ValueError):
        db.create_investigation("   ")


def test_database_duplicate_investigation_name(db) -> None:
    db.create_investigation("Case A")
    with pytest.raises(sqlite3.IntegrityError):
        db.create_investigation("Case A")


def test_database_parameterizes_names(db) -> None:
    payload = "x'); DROP TABLE investigations;--"
    investigation = db.create_investigation(payload)
    assert db.get_investigation(investigation)["name"] == payload
    assert db.list_investigations()


def test_report_generation_contains_case_and_is_safe_html(tmp_path, db) -> None:
    investigation = db.create_investigation("Case <script>alert(1)</script>", "Descrição")
    db.record_alert(
        "yara", "high", "Rule test", "Description", "yara",
        dedupe_key="report-test", investigation_id=investigation,
    )
    output = write_report(db, investigation, tmp_path / "reports" / "case.html")
    text = output.read_text(encoding="utf-8")
    assert "Case &lt;script&gt;" in text
    assert "Rule test" in text
    assert "<script>alert(1)</script>" not in text


def test_report_missing_investigation_raises(db, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        write_report(db, 999999, tmp_path / "missing.html")


def test_hash_file_errors(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        hash_file("")
    with pytest.raises(FileNotFoundError):
        hash_file(str(tmp_path / "missing"))


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses permission bits")
def test_config_save_fails_on_readonly_directory(tmp_path: Path) -> None:
    folder = tmp_path / "readonly"
    folder.mkdir()
    config = Config(folder / "config.json")
    config.set("analyst", "Blocked")
    folder.chmod(0o500)
    try:
        with pytest.raises(PermissionError):
            config.save()
    finally:
        folder.chmod(0o700)