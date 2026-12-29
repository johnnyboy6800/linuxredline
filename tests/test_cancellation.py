"""Cooperative cancellation for long-running analyses and evidence collection."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from linuxredline.core.errors import OperationCancelled
from linuxredline.core.evidence import collect_package
from linuxredline.core.integrity import create_baseline, verify_baseline
from linuxredline.core.persistence import PersistenceScanner
from linuxredline.core.yara_scan import YaraScanner


def test_yara_scan_checks_cancel_event(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "simple.yar").write_text('rule test { strings: $a = "needle" condition: $a }', encoding="utf-8")
    targets = tmp_path / "targets"
    targets.mkdir()
    (targets / "a.txt").write_text("needle", encoding="utf-8")
    scanner = YaraScanner(str(rules), 5)
    assert scanner.compile()
    event = threading.Event()
    event.set()
    with pytest.raises(OperationCancelled):
        scanner.scan_paths([str(targets)], cancel_event=event)


def test_integrity_create_cancels_before_writing_baseline(db, tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a.txt").write_text("a", encoding="utf-8")
    event = threading.Event()
    event.set()
    with pytest.raises(OperationCancelled):
        create_baseline(db, "cancelled", [str(root)], [], 100, cancel_event=event)
    assert db.list_baselines() == []


def test_integrity_verify_cancels(db, tmp_path: Path) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a.txt").write_text("a", encoding="utf-8")
    baseline = create_baseline(db, "base", [str(root)], [], 100)
    event = threading.Event()
    event.set()
    with pytest.raises(OperationCancelled):
        verify_baseline(db, baseline["baseline_id"], cancel_event=event)


def test_persistence_scan_cancels(tmp_path: Path) -> None:
    roots = {"systemd_system": [str(tmp_path)], "systemd_user": [], "cron": [], "shell": [], "ssh": [], "autostart": []}
    event = threading.Event()
    event.set()
    with pytest.raises(OperationCancelled):
        PersistenceScanner(roots).scan(cancel_event=event)


def test_evidence_collection_cancels_and_removes_partial_package(tmp_path, db) -> None:
    case = db.create_investigation("Caso cancelamento")
    config = tmp_path / "config.json"
    from linuxredline.config import Config

    config_obj = Config(config)
    config_obj.set("analyst", "Ana")
    config_obj.set("signing_key_path", str(tmp_path / "keys" / "signing.pem"))
    event = threading.Event()
    event.set()
    with pytest.raises(OperationCancelled):
        collect_package(db, tmp_path / "evidence", case, config_obj, cancel_event=event)
    assert list((tmp_path / "evidence").iterdir()) == []
    assert db.list_evidence_packages() == []