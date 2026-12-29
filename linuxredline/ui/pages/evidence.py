"""Evidence package collection, signed manifest verification and export."""

from __future__ import annotations

import getpass
import json
import threading
from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QGridLayout,
    QHeaderView,
    QPlainTextEdit,
    QProgressBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from ...core.export import export_evidence_package
from ...core.evidence import collect_package, verify_package
from ...core.i18n import t
from .. import theme
from ..widgets import (
    DataTable,
    StatCard,
    Task,
    button,
    format_bytes,
    label,
    local_time,
    row,
    toast,
    utc_time,
)
from .base import Page

STATUS_LABEL = {"valid": "Valid", "unsigned": "Intact, unsigned", "failed": "Failed", "unverified": "Not verified"}
STATUS_COLOR = {"valid": theme.GREEN, "unsigned": theme.YELLOW, "failed": theme.ACCENT, "unverified": theme.MUTED}
PROBLEM_LABEL = {"missing": "missing", "mismatched": "mismatched", "extra": "extra",
                 "manifest": "manifest altered", "signature": "invalid signature",
                 "legacy": "intact index, unsigned", "error": "error"}


def _short(value: str | None, size: int = 8) -> str:
    if not value:
        return "—"
    return value if len(value) <= size else f"{value[:size]}…"


def _status_pills() -> dict[str, str]:
    return {t(text): STATUS_COLOR[key] for key, text in STATUS_LABEL.items()}


def _status_text(key: str) -> str:
    return t(STATUS_LABEL.get(key, "Not verified"))


def _status_key(package, checked: dict[str, str]) -> str:
    return checked.get(package["path"], "unverified")


class VerificationHistoryDialog(QDialog):
    """Read-only history of every verification attempt for a collection (or all)."""

    def __init__(self, database, collection_id: str | None, parent=None) -> None:
        super().__init__(parent)
        self.database = database
        self.collection_id = collection_id
        self.setWindowTitle(
            t("Verification history")
            if collection_id is None
            else t("Verification — collection {id}", id=_short(collection_id, 12))
        )
        self.resize(1000, 600)
        layout = QVBoxLayout(self)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels([
            t("Date/time (UTC)"), t("Collection"), t("Analyst"), t("Result"), t("Files verified"), t("Details")
        ])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        for column in range(5):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.table.cellClicked.connect(lambda _row, _column: self._show_details())
        layout.addWidget(self.table)

        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setMinimumHeight(140)
        layout.addWidget(self.details)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.reload()

    def reload(self) -> None:
        records = self.database.list_verifications(collection_id=self.collection_id)
        self.table.setRowCount(len(records))
        for row, record in enumerate(records):
            key = "valid" if record["ok"] and record["signature_ok"] == 1 else (
                "unsigned" if record["ok"] and record["legacy"] else "failed"
            )
            values = [
                utc_time(record["verified_at_utc"]),
                _short(record["collection_id"], 12),
                record["verified_by"] or "—",
                _status_text(key),
                str(record["files_checked"]),
                self._summary(record),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 3:
                    item.setForeground(QColor(theme.GREEN) if record["ok"] else QColor(theme.ACCENT))
                self.table.setItem(row, column, item)
        if records:
            self.table.selectRow(0)
            self._show_details()
        else:
            self.details.clear()

    @staticmethod
    def _summary(record) -> str:
        problems = []
        if record["missing_json"] and record["missing_json"] != "[]":
            problems.append("missing")
        if record["mismatched_json"] and record["mismatched_json"] != "[]":
            problems.append("mismatched")
        if record["extra_json"] and record["extra_json"] != "[]":
            problems.append("extra")
        if record["manifest_altered"]:
            problems.append("manifest")
        if record["signature_ok"] == 0:
            problems.append("signature")
        if record["ok"] and record["legacy"]:
            problems.append("legacy")
        if record["error"]:
            problems.append("error")
        if not problems:
            return t("no problems")
        return ", ".join(t(PROBLEM_LABEL[key]) for key in problems)

    def _show_details(self) -> None:
        row = self.table.currentRow()
        records = self.database.list_verifications(collection_id=self.collection_id)
        if not (0 <= row < len(records)):
            self.details.clear()
            return
        record = records[row]
        lines = [
            f"{t('Verified at (UTC)')}: {record['verified_at_utc']}",
            f"{t('Analyst')}: {record['verified_by']}",
            f"{t('Result')}: {_status_text('valid' if record['ok'] else 'failed')}",
            f"{t('Files verified')}: {record['files_checked']}",
            f"{t('SHA-256 manifest')}: {record['manifest_sha256'] or '—'}",
            f"{t('Signature')}: {_status_text('valid' if record['signature_ok'] == 1 else ('failed' if record['signature_ok'] == 0 else 'unverified'))}",
            f"{t('Hash integrity')}: {_status_text('valid' if record['hash_ok'] == 1 else ('failed' if record['hash_ok'] == 0 else 'unverified'))}",
            f"{t('Legacy package (unsigned)')}: {t('Yes') if record['legacy'] else t('No')}",
            "",
            f"{t('Missing:')} " + (json.dumps(json.loads(record["missing_json"]), ensure_ascii=False)
                                   if record["missing_json"] != "[]" else t("none")),
            f"{t('Mismatched:')} " + (json.dumps(json.loads(record["mismatched_json"]), ensure_ascii=False)
                                      if record["mismatched_json"] != "[]" else t("none")),
            f"{t('Extra:')} " + (json.dumps(json.loads(record["extra_json"]), ensure_ascii=False)
                                 if record["extra_json"] != "[]" else t("none")),
            "",
            f"{t('Detail:')} " + (record["error"] or t("none")),
        ]
        self.details.setPlainText("\n".join(lines))


class EvidencePage(Page):
    key = "evidence"
    title = "Evidence"
    subtitle = "Read-only signed collection with Ed25519, unique ID, UTC, verification history and full export."

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self._checked: dict[str, str] = {}
        self._cancel_event = threading.Event()
        self._busy = False
        self._operation = ""
        self._build_ui()

    def _build_ui(self) -> None:
        self.case = QComboBox()
        self.case.setMinimumWidth(230)
        self.collect_button = button(t("Collect package"), self._collect, "primary")
        self.add_action(label(t("Case"), "muted"))
        self.add_action(self.case)
        self.add_action(self.collect_button)

        stats = QGridLayout()
        stats.setSpacing(10)
        self.stats = {}
        for index, (key, caption, color) in enumerate((
            ("count", t("Packages"), theme.BLUE), ("size", t("Total size"), theme.PURPLE),
            ("last", t("Last collection"), theme.GREEN))):
            self.stats[key] = StatCard(caption, color)
            stats.addWidget(self.stats[key], 0, index)
            stats.setColumnStretch(index, 1)
        self.content.addLayout(stats)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(True)
        self.progress.setVisible(False)
        self.content.addWidget(self.progress)

        self.verify_button = button(t("Verify integrity"), self._verify)
        self.manifest_button = button(t("View manifest"), self._manifest)
        self.history_button = button(t("Verification history"), self._history)
        self.open_button = button(t("Open folder"), self._open)
        self.content.addLayout(
            row(self.verify_button, self.manifest_button, self.history_button, self.open_button, stretch=True)
        )
        self.export_button = button(t("Export full package…"), self._export, "primary")
        self.content.addWidget(self.export_button)
        self.cancel_button = button(t("Cancel"), self._cancel, "danger")
        self.cancel_button.setEnabled(False)
        self.content.addWidget(self.cancel_button)

        self.table = DataTable(
            [t("Package"), t("Collection (UUID)"), t("Collected (UTC)"), t("Analyst"), t("Investigation"),
             t("Files"), t("Size"), t("Verification")],
            [300, 190, 190, 180, 200, 80, 100, 130],
            stretch=0,
            empty=t("No packages collected yet."),
            pills={7: _status_pills()},
        )
        self.table.selected.connect(lambda _d: self._update_buttons())
        self.content.addWidget(self.table, 1)

    def activate(self) -> None:
        selected = self.case.currentData()
        self.case.clear()
        self.case.addItem(t("Host only (no case)"), None)
        for case in self.db.list_investigations():
            self.case.addItem(case["name"], int(case["id"]))
        self.case.setCurrentIndex(max(0, self.case.findData(selected)))
        self._load()

    def _load(self) -> None:
        packages = self.db.list_evidence_packages()
        names = {c["id"]: c["name"] for c in self.db.list_investigations()}
        self.table.set_rows([
            {
                "key": p["id"],
                "data": p,
                "cells": [
                    p["name"],
                    _short(p["collection_id"], 12),
                    utc_time(p["created_at"]),
                    p["analyst"] or "—",
                    names.get(p["investigation_id"], "—"),
                    p["file_count"],
                    format_bytes(p["total_bytes"]),
                    _status_text(self._checked.get(p["path"], "unverified")),
                ],
                "sort": [None, p["created_at"], None, p["analyst"] or "", None, p["file_count"], p["total_bytes"]],
                "tip": p["path"],
            }
            for p in packages])
        self.stats["count"].set(len(packages))
        self.stats["size"].set(format_bytes(sum(p["total_bytes"] for p in packages)))
        self.stats["last"].set(utc_time(packages[0]["created_at"], "%d/%m/%Y %H:%M UTC") if packages else "—")
        self._update_buttons()

    def _update_buttons(self) -> None:
        has_selection = self.table.current_data() is not None
        for item in (self.verify_button, self.manifest_button, self.history_button, self.open_button, self.export_button):
            item.setEnabled(has_selection)

    def _collect(self) -> None:
        identifier = self.case.currentData()
        output = self.config.get("evidence_dir")
        self.collect_button.setEnabled(False)
        self.progress.setVisible(True)
        self._busy = True
        self._operation = "collect"
        self._cancel_event = threading.Event()
        self.cancel_button.setEnabled(True)
        Task.launch(
            lambda progress: collect_package(
                self.db,
                output,
                identifier,
                self.config,
                self._analyst(),
                cancel_event=self._cancel_event,
                progress=progress,
            ),
            self._collected,
            self._failed,
            cancel_event=self._cancel_event,
            on_progress=self._on_progress,
            on_cancelled=self._cancelled,
        )

    def _on_progress(self, phase: str, current: int, total: int) -> None:
        self.progress.setRange(0, max(total, 1))
        self.progress.setValue(current)
        name = t(phase)
        self.progress.setFormat(f"{name}: {current}/{total}" if total else name)

    def _analyst(self) -> str:
        return (self.config.get("analyst") or "").strip() or getpass.getuser()

    def _failed(self, error) -> None:
        self.collect_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self._busy = False
        self.progress.setVisible(False)
        self.progress.setFormat("")
        toast(self, t("Collection failed: {error}", error=str(error)), "error")

    def _collected(self, package) -> None:
        self.collect_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self._busy = False
        self._operation = ""
        self.progress.setVisible(False)
        self.progress.setFormat("")
        self._load()
        toast(
            self,
            t("Signed package: {count} artifacts, {size}.\nCollection: {id}\nAnalyst: {analyst}\n{path}",
              count=package.file_count, size=format_bytes(package.total_bytes), id=package.collection_id,
              analyst=package.analyst, path=package.directory),
        )

    def _cancelled(self) -> None:
        self.cancel_button.setEnabled(False)
        self._busy = False
        self.progress.setVisible(False)
        self.progress.setFormat("")
        if self._operation == "collect":
            self.collect_button.setEnabled(True)
        else:
            self.export_button.setEnabled(True)
        self._operation = ""
        toast(self, t("Operation cancelled. No result was recorded."), "warning")

    def _cancel(self) -> None:
        if not self.cancel_button.isEnabled():
            return
        self._cancel_event.set()
        self.cancel_button.setEnabled(False)
        toast(self, t("Cancelling…"), "warning")

    def _verify(self) -> None:
        package = self.table.current_data()
        if package is None:
            return
        path, stored = package["path"], package["manifest_json"]
        Task.launch(
            lambda: verify_package(path, stored),
            lambda result: self._verified(package, result),
            lambda error: toast(self, t("Verification failed: {error}", error=str(error)), "error"),
        )

    def _verified(self, package, result: dict) -> None:
        self._checked[package["path"]] = (
            "valid" if result.get("authenticated")
            else ("unsigned" if result.get("ok") and result.get("legacy") else "failed")
        )
        self._load()
        try:
            row = self.db.find_evidence_package(package["path"])
            self.db.add_verification(
                evidence_id=row["id"] if row is not None else None,
                collection_id=result.get("collection_id") or (row["collection_id"] if row is not None else None),
                package_path=package["path"],
                verified_by=self._analyst(),
                result=result,
            )
        except Exception as exc:  # the verification itself succeeded; history is best-effort
            toast(self, t("Verification completed, but the history could not be recorded: {error}", error=str(exc)), "error")
            return
        if result["ok"] and result.get("authenticated"):
            toast(self, t("Package intact and signed: {count} artifacts verified.", count=result["verified"]))
            return
        if result["ok"] and result.get("legacy"):
            toast(self, t("Intact by hash, but unsigned (explicit legacy mode)."), "warning")
            return
        problems = [result.get("error", "")]
        if result.get("signature_error"):
            problems.append(f"{t('Signature')}: {result['signature_error']}")
        for key, text in (("missing", t("Missing")), ("mismatched", t("Mismatched")), ("extra", t("Extra files"))):
            if result.get(key):
                problems.append(f"{text}: {', '.join(result[key])}")
        if result.get("manifest_altered"):
            problems.append(t("manifest.json differs from the copy registered in the database."))
        toast(self, "\n".join(problem for problem in problems if problem), "error")

    def _history(self) -> None:
        package = self.table.current_data()
        collection_id = package["collection_id"] if package is not None else None
        VerificationHistoryDialog(self.db, collection_id, self).exec()

    def _manifest(self) -> None:
        package = self.table.current_data()
        if package is None:
            return
        try:
            manifest = json.loads((Path(package["path"]) / "manifest.json").read_text(encoding="utf-8"))
            signature_path = Path(package["path"]) / "manifest.sig.json"
            signature = json.loads(signature_path.read_text(encoding="utf-8")) if signature_path.is_file() else {}
        except (OSError, ValueError) as exc:
            toast(self, t("Could not read manifest: {error}", error=str(exc)), "error")
            return
        text = json.dumps(manifest, ensure_ascii=False, indent=2)
        dialog = QDialog(self)
        dialog.setWindowTitle(t("Evidence manifest"))
        dialog.resize(820, 650)
        layout = QVBoxLayout(dialog)
        info = label(
            f"{t('Collection')}: {manifest.get('collection_id', '—')}\n"
            f"{t('Analyst')}: {manifest.get('analyst', '—')}\n"
            f"{t('Collected at (UTC)')}: {manifest.get('collected_at_utc', '—')}\n"
            f"{t('Signature')}: {t('present') if signature else t('missing/unreadable')} · key_id: "
            f"{(signature.get('key_id') or (manifest.get('signing') or {}).get('key_id', '—'))}",
            "small",
            wrap=True,
        )
        layout.addWidget(info)
        view = QPlainTextEdit(text)
        view.setReadOnly(True)
        layout.addWidget(view, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def _export(self) -> None:
        package = self.table.current_data()
        if package is None:
            return
        default = Path(package["path"]).parent / f"{Path(package['path']).name}.zip"
        output, _selected = QFileDialog.getSaveFileName(
            self,
            t("Export full evidence package"),
            str(default),
            f"{t('ZIP package')} (*.zip);;{t('All files')} (*)",
        )
        if not output:
            return
        self.export_button.setEnabled(False)
        self._busy = True
        self._operation = "export"
        self._cancel_event = threading.Event()
        self.cancel_button.setEnabled(True)
        Task.launch(
            lambda: export_evidence_package(package["path"], output, self.db, self._analyst(),
                                            cancel_event=self._cancel_event),
            self._exported,
            lambda error: (self.export_button.setEnabled(True), self.cancel_button.setEnabled(False),
                           self._busy_false(), toast(self, t("Export failed: {error}", error=str(error)), "error")),
            cancel_event=self._cancel_event,
            on_cancelled=self._cancelled,
        )

    def _busy_false(self) -> None:
        self._busy = False
        self._operation = ""

    def _exported(self, result: dict) -> None:
        self.export_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self._busy = False
        self._operation = ""
        self._load()
        toast(
            self,
            t("Full package exported: {path}\n{count} files, {verification_count} verifications in history.",
              path=result["path"], count=result["file_count"], verification_count=result["verification_count"]),
        )

    def _open(self) -> None:
        package = self.table.current_data()
        if package is None:
            return
        if not Path(package["path"]).is_dir() or not QDesktopServices.openUrl(QUrl.fromLocalFile(package["path"])):
            toast(self, t("Could not open {path}", path=package["path"]), "error")