"""Progress reporting for long-running scans and evidence collection."""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from linuxredline.config import Config
from linuxredline.core.errors import OperationCancelled
from linuxredline.core.evidence import collect_package
from linuxredline.core.persistence import DEFAULT_ROOTS, PersistenceScanner
from linuxredline.core.yara_scan import YaraScanner


def _rule_set(tmp_path: Path) -> tuple[Path, Path]:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "probe.yar").write_text(
        'rule probe { strings: $a = "needle" condition: $a }', encoding="utf-8"
    )
    targets = tmp_path / "targets"
    targets.mkdir()
    for index in range(30):
        (targets / f"f{index:02d}.txt").write_text(
            "needle" if index % 3 == 0 else "plain", encoding="utf-8"
        )
    return rules, targets


def test_yara_scan_progress_reaches_total(tmp_path: Path) -> None:
    rules, targets = _rule_set(tmp_path)
    scanner = YaraScanner(rules)
    assert scanner.compile()
    events = []
    summary = scanner.scan_paths(
        [str(targets)], progress=lambda phase, current, total: events.append((phase, current, total))
    )
    assert summary.files_scanned == 30
    assert events[0] == ("scanning files", 0, 30)
    assert events[-1] == ("scanning files", 30, 30)
    assert {total for _, _, total in events} == {30}
    assert events[-1][1] == 30


def test_yara_processes_progress_reaches_total(tmp_path: Path) -> None:
    rules, _ = _rule_set(tmp_path)
    scanner = YaraScanner(rules)
    assert scanner.compile()
    events = []
    summary = scanner.scan_processes(
        [os.getpid()], progress=lambda phase, current, total: events.append((phase, current, total))
    )
    assert summary.files_scanned == 1
    assert events[0] == ("scanning executables", 0, 1)
    assert events[-1] == ("scanning executables", 1, 1)


def test_persistence_progress_has_five_steps() -> None:
    events = []
    roots = {key: [] for key in DEFAULT_ROOTS}
    findings = PersistenceScanner(roots).scan(
        progress=lambda phase, current, total: events.append((phase, current, total))
    )
    assert findings == []
    assert events[0] == ("preparing", 0, 5)
    assert events[-1] == ("autostart", 5, 5)
    assert [current for _, current, _ in events] == [0, 1, 2, 3, 4, 5]


def test_collect_progress_reaches_eight_steps(tmp_path: Path, db) -> None:
    case = db.create_investigation("Caso progresso")
    config = Config(tmp_path / "config.json")
    config.set("analyst", "Ana")
    config.set("signing_key_path", str(tmp_path / "keys" / "signing.pem"))
    events = []
    package = collect_package(
        db,
        tmp_path / "evidence",
        case,
        config,
        progress=lambda phase, current, total: events.append((phase, current, total)),
    )
    assert package.file_count >= 5
    assert events[0] == ("host", 1, 8)
    assert events[-1] == ("saving record", 8, 8)
    assert [current for _, current, _ in events] == list(range(1, 9))


def test_yara_cancel_mid_flight(tmp_path: Path) -> None:
    rules, targets = _rule_set(tmp_path)
    scanner = YaraScanner(rules)
    assert scanner.compile()

    event = threading.Event()
    calls = {"count": 0}

    class Proxy:
        def __init__(self, inner):
            self._inner = inner

        def match(self, **kwargs):
            calls["count"] += 1
            if calls["count"] == 5:
                event.set()
            return self._inner.match(**kwargs)

    scanner.rules = Proxy(scanner.rules)
    with pytest.raises(OperationCancelled):
        scanner.scan_paths([str(targets)], cancel_event=event)
    assert calls["count"] >= 5


def test_collect_cancel_mid_flight_cleans_up(tmp_path: Path, db) -> None:
    case = db.create_investigation("Caso cancelamento com progresso")
    config = Config(tmp_path / "config.json")
    config.set("analyst", "Ana")
    config.set("signing_key_path", str(tmp_path / "keys" / "signing.pem"))

    event = threading.Event()
    events = []

    def progress(phase, current, total):
        events.append((phase, current, total))
        if current == 1:
            event.set()

    with pytest.raises(OperationCancelled):
        collect_package(
            db,
            tmp_path / "evidence",
            case,
            config,
            cancel_event=event,
            progress=progress,
        )
    assert events and events[0] == ("host", 1, 8)
    assert list((tmp_path / "evidence").iterdir()) == []