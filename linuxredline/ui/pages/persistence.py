"""Persistence mechanism discovery for systemd, cron, shells, SSH and autostart."""

from __future__ import annotations

import threading

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QLineEdit, QProgressBar, QSplitter

from ...core.i18n import t
from ...core.persistence import PersistenceScanner
from ..theme import SEVERITY_LABELS
from ..widgets import (
    SEVERITY_PILLS, DataTable, DetailPanel, Task, button, copy_text, label, now_text, row, severity_cells, toast,
)
from .base import Page

PHASES = {"preparing": "Preparing", "systemd": "systemd", "cron": "cron", "shell": "shell",
          "ssh": "SSH", "autostart": "Autostart"}


class PersistencePage(Page):
    key = "persistence"
    title = "Persistence"
    subtitle = "systemd, cron, shell startup, SSH keys and desktop autostart."

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self.findings: list = []
        self._cancel_event = threading.Event()
        self._build_ui()

    def _build_ui(self) -> None:
        self.status = label(t("No scan performed."), "small")
        self.scan_button = button(t("Scan persistence"), self.scan, "primary")
        self.cancel_button = button(t("Cancel"), self._cancel, "danger")
        self.cancel_button.setEnabled(False)
        self.add_action(self.status)
        self.register_button = button(t("Register relevant"), self._register_relevant,
                                      tip=t("Registers medium-or-higher findings shown as alerts."))
        self.register_button.setEnabled(False)
        self.add_action(self.register_button)
        self.add_action(self.scan_button)
        self.add_action(self.cancel_button)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        self.content.addWidget(self.progress)

        self.search = QLineEdit()
        self.search.setPlaceholderText(t("Filter by name, location or content…"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _t: self._fill())
        self.kind = QComboBox()
        self.kind.addItem(t("All types"), None)
        for name in ("systemd", "cron", "shell", "ssh", "autostart"):
            self.kind.addItem(name, name)
        self.severity = QComboBox()
        self.severity.addItem(t("All severities"), None)
        for key, text in SEVERITY_LABELS.items():
            self.severity.addItem(t(text), key)
        for combo in (self.kind, self.severity):
            combo.currentIndexChanged.connect(lambda _i: self._fill())
        self.content.addLayout(row((self.search, 1), self.kind, self.severity,
                                   button(t("Export CSV"), lambda: self.table.export_csv())))

        splitter = QSplitter()
        self.table = DataTable([t("Severity"), t("Type"), t("Name"), t("Location"), t("Owner"), t("Mode"), t("Modified")],
                               [100, 90, 220, 320, 80, 70, 150], pills={0: SEVERITY_PILLS},
                               sort=(0, Qt.SortOrder.DescendingOrder),
                               empty=t('Click "Scan persistence" to inventory this host\'s persistence mechanisms.'))
        self.table.selected.connect(self._show)
        self.panel = DetailPanel(t("Select a finding to see indicators and content."))
        splitter.addWidget(self.table)
        splitter.addWidget(self.panel)
        splitter.setSizes([760, 420])
        splitter.setChildrenCollapsible(False)
        self.content.addWidget(splitter, 1)

    def scan(self) -> None:
        self._cancel_event = threading.Event()
        self.scan_button.setEnabled(False)
        self.register_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self.progress.setVisible(True)
        self.progress.setRange(0, 5)
        self.progress.setValue(0)
        self.progress.setFormat("")
        self.status.setText(t("Scanning…"))
        Task.launch(
            lambda progress: PersistenceScanner().scan(
                cancel_event=self._cancel_event, progress=progress
            ),
            self._scanned,
            self._failed,
            on_progress=self._on_progress,
            on_cancelled=self._cancelled,
        )

    def _on_progress(self, phase: str, current: int, total: int) -> None:
        self.progress.setRange(0, max(total, 1))
        self.progress.setValue(current)
        name = t(PHASES.get(phase, phase))
        self.progress.setFormat(f"{name}: {current}/{total}" if total else name)
        self.status.setText(t("Scanning persistence… {current}/{total}", current=current, total=total))

    def _cancel(self) -> None:
        if not self.cancel_button.isEnabled():
            return
        self._cancel_event.set()
        self.cancel_button.setEnabled(False)
        self.status.setText(t("Cancelling…"))

    def _cancelled(self) -> None:
        self.scan_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self.register_button.setEnabled(False)
        self.progress.setVisible(False)
        self.progress.setFormat("")
        self.status.setText(t("Persistence scan cancelled."))

    def _failed(self, error) -> None:
        self.scan_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self.progress.setVisible(False)
        self.progress.setFormat("")
        self.status.setText(t("Scan failed."))
        toast(self, t("Scan failed: {error}", error=str(error)), "error")

    def _scanned(self, findings: list) -> None:
        self.findings = findings
        self.scan_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self.register_button.setEnabled(bool(findings))
        self.progress.setVisible(False)
        self.progress.setFormat("")
        self._fill()
        self.status.setText(t("{count} findings · {time}", count=len(findings), time=now_text()))

    def _visible_findings(self) -> list:
        needle = self.search.text().strip().casefold()
        return [f for f in self.findings
                if self.kind.currentData() in (None, f.kind) and self.severity.currentData() in (None, f.severity)
                and (not needle or needle in f"{f.name} {f.location} {f.details}".casefold())]

    def _fill(self) -> None:
        rows = []
        for f in self._visible_findings():
            text, rank = severity_cells(f.severity)
            rows.append({"key": _dedupe(f), "data": f,
                         "cells": [text, f.kind, f.name, f.location, f.owner, f.mode_octal, f.mtime],
                         "sort": [rank]})
        self.table.set_rows(rows)

    def _show(self, f) -> None:
        if f is None:
            self.panel.clear()
            return
        panel = self.panel
        panel.start(f.name, f.location)
        panel.severity(f.severity)
        panel.add(row(button(t("Register alert"), lambda: self._register([f]), "primary"),
                      button(t("Copy path"), lambda: copy_text(self, f.location)), stretch=True))
        panel.section(t("Indicators"))
        for indicator in f.indicators:
            panel.text(f"•  {indicator}")
        panel.section(t("File"))
        values = [(t("Type"), f.kind), (t("Owner / group"), f"{f.owner} / {f.group}"), (t("Permissions"), f.mode_octal),
                  (t("Modified"), f.mtime),
                  (t("Enabled"), "-" if f.enabled is None else (t("Yes") if f.enabled else t("No")))]
        if f.line_number is not None:
            values.append((t("Line"), f.line_number))
        panel.pairs(values)
        panel.section(t("Content"))
        panel.code(f.details.replace(" | ", "\n"), 180)

    def _register_relevant(self) -> None:
        relevant = [f for f in self._visible_findings() if f.severity in ("critical", "high", "medium")]
        if not relevant:
            toast(self, t("No medium or higher finding in the current view."), "warning")
            return
        self._register(relevant)

    def _register(self, findings: list) -> None:
        try:
            for f in findings:
                self.db.record_alert(
                    category="persistence", severity=f.severity, title=f"{f.kind}: {f.name}",
                    description=f"{f.details}\n\n{t('Indicators')}:\n" + "\n".join(f"- {i}" for i in f.indicators),
                    source="persistence", location=f.location, dedupe_key=_dedupe(f),
                    data={"owner": f.owner, "mode": f.mode_octal, "enabled": f.enabled})
        except Exception as exc:
            toast(self, t("Failed to register: {error}", error=str(exc)), "error")
            return
        self.data_changed.emit()
        toast(self, t("{count} alert(s) registered.", count=len(findings)))


def _dedupe(f) -> str:
    return f"persistence:{f.kind}:{f.location}:{f.name}:{f.line_number or 0}"