import threading
import time

import pytest
from PySide6.QtWidgets import QApplication

from linuxredline.config import Config
from linuxredline.core.errors import OperationCancelled
from linuxredline.core.evidence import collect_package, verify_package
from linuxredline.ui.main_window import MainWindow
from linuxredline.ui.pages.evidence import VerificationHistoryDialog
from linuxredline.ui.theme import apply_stylesheet
from linuxredline.ui.widgets import Task


def settle(timeout=60):
    end = time.time() + timeout
    while True:
        QApplication.processEvents()
        if not Task.active:
            return
        assert time.time() < end, "background task did not finish"
        time.sleep(0.01)


@pytest.fixture
def window(db, tmp_path):
    app = QApplication.instance() or QApplication([])
    apply_stylesheet(app)
    config = Config(tmp_path / "config.json")
    view = MainWindow(db, config)
    view.show()
    yield view
    settle()
    view.pages["monitor"].shutdown()
    view.hide()


def test_task_cooperative_cancellation(window) -> None:
    started = threading.Event()
    release = threading.Event()
    cancelled: list[bool] = []

    def work() -> None:
        started.set()
        assert release.wait(5)
        raise OperationCancelled("cancelado")

    event = threading.Event()
    task = Task.launch(
        work,
        lambda result: None,
        lambda error: None,
        cancel_event=event,
        on_cancelled=lambda: cancelled.append(True),
    )
    assert started.wait(5)
    event.set()
    release.set()
    settle(timeout=5)
    assert cancelled == [1]
    assert task not in Task.active


def test_every_page_opens(window):
    for key in window.pages:
        window.show_page(key)
        settle()


def test_select_a_row_on_inventory_pages(window):
    for key in ("processes", "network", "persistence"):
        window.show_page(key)
        if key == "persistence":
            window.pages[key].scan()
        settle()
        table = window.pages[key].table
        if table.rowCount():
            table.selectRow(0)
            settle()
            window.pages[key].refresh() if key != "persistence" else None
            settle()
            assert table.current_data() is not None


def test_alert_assignment_flow(window, db):
    case = db.create_investigation("caso")
    alert = db.record_alert("c", "high", "t", "d", "s")
    page = window.pages["investigation"]
    window.show_page("investigation")
    page.current_id = page.UNASSIGNED
    page.activate()
    page.alerts.select_key(alert)
    page._assign()
    assert db.get_alert(alert)["investigation_id"] == case


def test_integrity_and_yara_flow(window, db, tmp_path):
    from linuxredline.core.integrity import create_baseline

    (tmp_path / "f").write_text("LINUXREDLINE_SCAN_MARKER")
    create_baseline(db, "b", [str(tmp_path / "f")], [], 1000)
    page = window.pages["integrity"]
    window.show_page("integrity")
    (tmp_path / "f").write_text("changed")
    page._verify()
    settle()
    assert page.results.rowCount() == 1
    (tmp_path / "f").write_text("LINUXREDLINE_SCAN_MARKER")
    yara = window.pages["yara"]
    window.show_page("yara")
    yara.paths.setText(str(tmp_path / "f"))
    yara._scan()
    settle()
    yara.table.selectRow(0)
    assert yara.matches and yara.table.current_data() is not None


def test_monitor_start_stop(window):
    page = window.pages["monitor"]
    window.show_page("monitor")
    page.start()
    settle()
    page._tick()
    settle()
    page.pause()
    page.start()
    page.stop()


def test_settings_persists_analyst_and_key_path(window):
    window.show_page("settings")
    page = window.pages["settings"]
    page.analyst.setText("Analista Teste")
    page.key_path.setText("/tmp/teste-signing.pem")
    page._save()
    assert window.config.get("analyst") == "Analista Teste"
    assert window.config.get("signing_key_path") == "/tmp/teste-signing.pem"


def test_evidence_collect_verify_records_history(window, db, tmp_path):
    window.config.set("analyst", "Analista UI")
    window.config.set("signing_key_path", str(tmp_path / "signing.pem"))
    window.config.set("evidence_dir", str(tmp_path / "evidence"))
    window.show_page("evidence")
    page = window.pages["evidence"]
    page._collect()
    settle()
    assert page.table.rowCount() == 1
    page.table.selectRow(0)
    settle()
    assert page.table.current_data() is not None
    page._verify()
    settle()
    assert page._checked.get(page.table.current_data()["path"]) in ("Valid", "Válido", "valid")
    history = db.list_verifications()
    assert len(history) == 1 and history[0]["ok"] == 1


def test_evidence_history_dialog_shows_record(window, db, tmp_path):
    case = db.create_investigation("Caso de interface")
    window.config.set("analyst", "Analista UI")
    window.config.set("signing_key_path", str(tmp_path / "signing.pem"))
    package = collect_package(db, tmp_path / "evidence", case, window.config)
    stored = db.find_evidence_package(package.directory)
    result = verify_package(package.directory, stored["manifest_json"])
    db.add_verification(
        evidence_id=stored["id"],
        collection_id=result["collection_id"],
        package_path=package.directory,
        verified_by="Analista UI",
        result=result,
    )
    window.show_page("evidence")
    dialog = VerificationHistoryDialog(db, result["collection_id"], window)
    try:
        assert dialog.table.rowCount() == 1
        assert dialog.table.item(0, 3).text() in ("Valid", "Válido")
        assert "Analista UI" in dialog.details.toPlainText()
    finally:
        dialog.close()


def test_progress_slots_update_bars(window) -> None:
    yara = window.pages["yara"]
    yara._on_progress("scanning files", 5, 30)
    assert yara.progress.maximum() == 30
    assert yara.progress.value() == 5
    assert "5/30" in yara.progress.format() or "5 de 30" in yara.progress.format()

    persistence = window.pages["persistence"]
    persistence._on_progress("cron", 2, 5)
    assert persistence.progress.maximum() == 5
    assert persistence.progress.value() == 2

    evidence = window.pages["evidence"]
    evidence._on_progress("host", 1, 8)
    assert evidence.progress.maximum() == 8
    assert evidence.progress.value() == 1


def test_yara_scan_wires_progress_end_to_end(window, tmp_path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "probe.yar").write_text(
        'rule probe { strings: $a = "needle" condition: $a }', encoding="utf-8"
    )
    targets = tmp_path / "targets"
    targets.mkdir()
    for index in range(40):
        (targets / f"{index}.txt").write_text("needle" if index % 2 == 0 else "plain", encoding="utf-8")

    page = window.pages["yara"]
    page.rules.setText(str(rules))
    page.paths.setText(str(targets))
    page.processes.setChecked(False)
    page._scan()
    settle()

    assert "in 40 files" in page.status.text()
    assert page.table.rowCount() == 20
    assert not page.progress.isVisible()


def test_first_run_wizard_and_notification_history_open(tmp_path):
    from linuxredline.core.db import Database
    from linuxredline.core.notifications import NotificationService
    from linuxredline.ui.notifications import NotificationsDialog
    from linuxredline.ui.onboarding import OnboardingDialog

    QApplication.instance() or QApplication([])
    config = Config(tmp_path / "config.json")
    config.set("virustotal_api_key", "keep-me")
    database = Database(str(tmp_path / "n.db"))
    try:
        assert OnboardingDialog(config).vt_key.text() == "keep-me"
        NotificationService(database, config).notify("process", "title", "body", "high")
        assert "body" in NotificationsDialog(database).details.toPlainText()
    finally:
        database.close()


def test_restoring_defaults_returns_the_interface_to_english(tmp_path, monkeypatch):
    from linuxredline.core.db import Database
    from linuxredline.core.i18n import set_language
    from linuxredline.ui.pages import settings

    QApplication.instance() or QApplication([])
    config = Config(tmp_path / "config.json")
    config.set("language", "pt-BR")
    database = Database(str(tmp_path / "s.db"))
    changes = []
    monkeypatch.setattr(settings, "confirm", lambda *a: True)
    try:
        page = settings.SettingsPage(database, config)
        page.language_changed.connect(changes.append)
        page._reset()
        assert changes == ["en"]
    finally:
        set_language("en")
        database.close()
