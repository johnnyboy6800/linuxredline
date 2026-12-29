import json
import os

from linuxredline.config import Config
from linuxredline.core.evidence import collect_package, verify_package
from linuxredline.core.integrity import create_baseline, verify_baseline
from linuxredline.core.monitor import MonitorEngine
from linuxredline.core.persistence import PersistenceScanner
from linuxredline.core.reports import build_report
from linuxredline.core.yara_scan import YaraScanner


def test_alert_upsert_returns_stable_id(db):
    first = db.record_alert("c", "low", "t", "d", "s", dedupe_key="a")
    db.record_alert("c", "low", "t", "d", "s", dedupe_key="b")
    assert db.record_alert("c", "low", "t", "d2", "s", dedupe_key="a") == first
    assert db.get_alert(first)["occurrences"] == 2


def test_integrity_reports_every_kind_of_change(db, tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    for name in ("modify", "remove", "mode", "same", "grow"):
        (root / name).write_text("x")
    (root / "link").symlink_to(root / "same")
    base = create_baseline(db, "b", [str(root)], [], 100)
    assert base["file_count"] == 5 and base["skipped_symlinks"] == 1
    (root / "modify").write_text("y")
    (root / "remove").unlink()
    (root / "mode").chmod(0o777)
    (root / "new").write_text("n")
    (root / "grow").write_text("z" * 500)  # over the limit: not a removal
    result = verify_baseline(db, base["baseline_id"])
    by_path = {os.path.basename(c.path): c.status for c in result["changes"]}
    assert by_path == {"modify": "modified", "remove": "missing", "mode": "metadata", "new": "added", "grow": "unverified"}
    assert result["counts"]["unchanged"] == 1
    assert all(c.hash_prefix for c in result["changes"])


def test_persistence_keeps_repeated_exec_lines_and_timers(tmp_path):
    units = tmp_path / "units"
    units.mkdir()
    (units / "x.service").write_text("[Service]\nExecStart=/tmp/evil\nExecStart=/usr/bin/true\n")
    (units / "x.timer").write_text("[Timer]\nOnCalendar=*:*\n")
    found = {f.name: f for f in PersistenceScanner({"systemd_system": [str(units)]}).scan()}
    assert found["x.service"].severity == "high"
    assert "OnCalendar=*:*" in found["x.timer"].details
    assert any("frequent" in i.lower() for i in found["x.timer"].indicators)


def test_yara_reports_real_offsets(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yar").write_text('rule R { strings: $a = "MARK" condition: $a }')
    target = tmp_path / "file"
    target.write_text("0123456789MARK")
    summary = YaraScanner(rules).scan_paths([str(target)])
    assert summary.matches[0].strings == [(10, "$a")]


def test_monitor_does_not_flood_on_a_new_directory(tmp_path):
    engine = MonitorEngine([str(tmp_path)])
    engine.reset()
    other = tmp_path.parent / (tmp_path.name + "-other")
    other.mkdir()
    (other / "old").write_text("x")
    engine.directories.append(str(other))
    (tmp_path / "fresh").write_text("x")
    events, _ = engine.tick()
    paths = [e.data.get("path") for e in events if e.event_type == "file_created"]
    assert paths == [str(tmp_path / "fresh")]


def test_evidence_package_detects_tampering(db, tmp_path):
    case = db.create_investigation("caso")
    config = Config(tmp_path / "config.json")
    package = collect_package(db, tmp_path / "ev", case, config)
    stored = db.list_evidence_packages()[0]["manifest_json"]
    assert verify_package(package.directory, stored)["ok"]
    (package.directory / "planted").write_text("x")
    assert verify_package(package.directory, stored)["extra"] == ["planted"]
    (package.directory / "planted").unlink()
    manifest = json.loads((package.directory / "manifest.json").read_text())
    manifest["hostname"] = "forged"
    (package.directory / "manifest.json").write_text(json.dumps(manifest))
    assert verify_package(package.directory, stored)["manifest_altered"]
    assert "caso" in build_report(db, case)


def test_db_override_is_not_saved(tmp_path):
    config = Config(tmp_path / "c.json")
    original = config.get("db_path")
    config.override("db_path", "/tmp/session.db")
    config.save()
    assert config.get("db_path") == "/tmp/session.db"
    assert Config(tmp_path / "c.json").get("db_path") == original


def test_periodic_cron_scripts_are_one_finding_each(tmp_path):
    daily = tmp_path / "cron.daily"
    daily.mkdir()
    job = daily / "job"
    job.write_text("#!/bin/sh\nif [ -d /run ]; then\n  true\nfi\n")
    job.chmod(0o644)  # o teste pressupõe um script não gravável por grupo/outros
    found = PersistenceScanner({"cron": [str(daily)]}).scan()
    assert [f.name for f in found] == ["job: daily"] and found[0].severity == "low"
