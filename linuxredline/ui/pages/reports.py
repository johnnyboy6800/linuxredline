"""HTML report generation for an investigation."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QComboBox, QFileDialog, QFormLayout, QLineEdit

from ...core.i18n import t
from ...core.reports import write_report
from ..widgets import Card, DataTable, Task, button, label, local_time, row, toast
from .base import Page


class ReportsPage(Page):
    key = "reports"
    title = "Reports"
    subtitle = "HTML report with notes, alerts and host state at generation time."

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self.generated: list[tuple[str, str, str]] = []
        self._auto_path = ""
        self._build_ui()

    def _build_ui(self) -> None:
        card = Card(t("New report"))
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.case = QComboBox()
        self.case.currentIndexChanged.connect(lambda _i: self._describe())
        form.addRow(t("Investigation"), self.case)
        self.output = QLineEdit()
        form.addRow(t("Output file"), row((self.output, 1), button(t("Browse…"), self._browse)))
        card.body.addLayout(form)
        self.info = label("", "muted", wrap=True)
        card.body.addWidget(self.info)
        self.generate_button = button(t("Generate report"), self._generate, "primary")
        card.body.addLayout(row(self.generate_button, stretch=True))
        self.content.addWidget(card)

        history = Card(t("Generated this session"))
        self.table = DataTable([t("Time"), t("Investigation"), t("File")], [100, 240], stretch=2,
                               empty=t("No reports generated in this session."))
        self.table.doubleClicked.connect(lambda _i: self._open())
        history.body.addWidget(self.table)
        self.open_button = button(t("Open report"), self._open)
        self.open_button.setEnabled(False)
        self.table.selected.connect(lambda data: self.open_button.setEnabled(data is not None))
        history.body.addLayout(row(self.open_button, stretch=True))
        self.content.addWidget(history, 1)

    def activate(self) -> None:
        selected = self.case.currentData()
        self.case.blockSignals(True)
        self.case.clear()
        for case in self.db.list_investigations():
            self.case.addItem(case["name"], int(case["id"]))
        self.case.setCurrentIndex(max(0, self.case.findData(selected)) if self.case.count() else -1)
        self.case.blockSignals(False)
        if not self.output.text() or self.output.text() == self._auto_path:
            self._suggest()
        self._describe()

    def settings_changed(self) -> None:
        self._suggest()

    def _suggest(self) -> None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self._auto_path = str(Path(self.config.get("report_dir")) / t("report_{timestamp}.html", timestamp=stamp))
        self.output.setText(self._auto_path)

    def _describe(self) -> None:
        identifier = self.case.currentData()
        self.generate_button.setEnabled(identifier is not None)
        if identifier is None:
            self.info.setText(t("Create an investigation to generate reports."))
            return
        alerts = self.db.list_alerts(investigation_id=identifier, limit=500)
        notes = self.db.list_notes(identifier)
        self.info.setText(t("This case has {alerts} alert(s) and {notes} note(s), updated at {time}.",
                           alerts=len(alerts), notes=len(notes),
                           time=local_time(self.db.get_investigation(identifier)["updated_at"])))

    def _browse(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, t("Save report"), self.output.text(), "HTML (*.html)")
        if path:
            self.output.setText(path)

    def _generate(self) -> None:
        identifier, name = self.case.currentData(), self.case.currentText()
        text = self.output.text().strip()
        if identifier is None or not text:
            toast(self, t("Choose the investigation and output file."), "warning")
            return
        output = Path(text).expanduser()
        if not output.suffix:
            output = output.with_suffix(".html")
        self.generate_button.setEnabled(False)
        self.generate_button.setText(t("Generating..."))
        Task.launch(lambda: write_report(self.db, identifier, output, self.config.get("language", "en")),
                    lambda path: self._done(name, path), self._failed)

    def _reset_button(self) -> None:
        self.generate_button.setText(t("Generate report"))
        self.generate_button.setEnabled(self.case.currentData() is not None)

    def _failed(self, error) -> None:
        self._reset_button()
        toast(self, t("Failed to generate: {error}", error=str(error)), "error")

    def _done(self, name: str, path: Path) -> None:
        self._reset_button()
        stamp = datetime.now().strftime("%H:%M:%S")
        self.generated.insert(0, (stamp, name, str(path)))
        self._fill_history()
        self.table.select_key(f"{self.generated[0][0]}|{path}")
        if str(path) == self._auto_path:
            self._suggest()
        toast(self, t("Report generated at {path}", path=path))

    def _fill_history(self) -> None:
        self.table.set_rows([{"key": f"{when}|{path}", "data": path, "cells": [when, name, path]}
                             for when, name, path in self.generated])

    def restore_history(self, generated: list[tuple[str, str, str]]) -> None:
        self.generated = list(generated)
        self._fill_history()

    def _open(self) -> None:
        path = self.table.current_data()
        if not path or not Path(path).is_file():
            toast(self, t("The file is not available."), "warning")
            return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(path)):
            toast(self, t("Could not open {path}", path=path), "error")