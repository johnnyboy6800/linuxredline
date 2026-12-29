"""YARA rule scanning with match inspection and alert registration."""

from __future__ import annotations

import json
import threading

import psutil
from PySide6.QtWidgets import QCheckBox, QFileDialog, QFormLayout, QLineEdit, QProgressBar, QSpinBox, QSplitter

from ...core.i18n import t
from ...core.yara_scan import YaraScanner
from ..widgets import (
    SEVERITY_PILLS, Card, DataTable, DetailPanel, Task, button, copy_text, label, row, severity_cells, toast,
)
from .base import Page


def _severity(match) -> str:
    value = str(match.meta.get("severity", "medium")).lower()
    return value if value in {"critical", "high", "medium", "low", "info"} else "medium"


class YaraScannerPage(Page):
    key = "yara"
    title = "YARA Scanner"
    subtitle = "Compile rules and scan files and process executables."

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self.matches: list = []
        self._cancel_event = threading.Event()
        self._build_ui()

    def _build_ui(self) -> None:
        self.register_button = button(t("Register all as alerts"), lambda: self._register(self.matches))
        self.register_button.setEnabled(False)
        self.scan_button = button(t("Start scan"), self._scan, "primary")
        self.cancel_button = button(t("Cancel"), self._cancel, "danger")
        self.cancel_button.setEnabled(False)
        self.add_action(self.register_button)
        self.add_action(self.scan_button)
        self.add_action(self.cancel_button)

        card = Card(t("Scan configuration"))
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.rules = QLineEdit()
        form.addRow(t("Rules directory"), row((self.rules, 1), button(t("Search…"), self._browse)))
        self.paths = QLineEdit()
        self.paths.setPlaceholderText("/tmp, /var/tmp, /usr/bin")
        self.paths.returnPressed.connect(self._scan)
        form.addRow(t("Targets (comma)"), self.paths)
        self.max_size = QSpinBox()
        self.max_size.setRange(1, 2048)
        self.max_size.setSuffix(" MB")
        self.timeout = QSpinBox()
        self.timeout.setRange(1, 300)
        self.timeout.setSuffix(" s")
        self.processes = QCheckBox(t("Include process executables"))
        form.addRow(t("Maximum size"), row(self.max_size, label(t("Timeout per file"), "muted"), self.timeout,
                                          self.processes, stretch=True))
        card.body.addLayout(form)
        self.content.addWidget(card)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(True)
        self.progress.setVisible(False)
        self.content.addWidget(self.progress)
        self.status = label(t("Ready to scan."), "muted")
        self.content.addLayout(row((self.status, 1), button(t("Export CSV"), lambda: self.table.export_csv())))

        splitter = QSplitter()
        self.table = DataTable([t("Severity"), t("Rule"), t("File"), t("Tags"), t("Matches")], [100, 230, 380, 110],
                               stretch=2, pills={0: SEVERITY_PILLS}, empty=t("No matches to show."))
        self.table.selected.connect(self._show)
        self.panel = DetailPanel(t("Select a match to see metadata, strings and offsets."))
        splitter.addWidget(self.table)
        splitter.addWidget(self.panel)
        splitter.setSizes([760, 400])
        splitter.setChildrenCollapsible(False)
        self.content.addWidget(splitter, 1)
        self.settings_changed()

    def settings_changed(self) -> None:
        self.rules.setText(str(self.config.get("yara_rules_dir", "")))
        self.paths.setText(", ".join(self.config.get("yara_paths", [])))
        self.max_size.setValue(max(1, int(self.config.get("yara_max_file_size", 64 << 20)) >> 20))
        self.timeout.setValue(int(self.config.get("yara_timeout_seconds", 30)))
        self.processes.setChecked(bool(self.config.get("scan_process_executables", False)))

    def _browse(self) -> None:
        directory = QFileDialog.getExistingDirectory(self, t("YARA rules directory"), self.rules.text())
        if directory:
            self.rules.setText(directory)

    def _scan(self) -> None:
        if not self.scan_button.isEnabled():
            return
        paths = [p.strip() for p in self.paths.text().split(",") if p.strip()]
        if not paths and not self.processes.isChecked():
            toast(self, t("Provide at least one target."), "warning")
            return
        rules, size = self.rules.text().strip(), self.max_size.value() << 20
        timeout, include = self.timeout.value(), self.processes.isChecked()
        self._cancel_event = threading.Event()

        def work(progress):
            scanner = YaraScanner(rules, timeout)
            if not scanner.compile():
                raise RuntimeError("; ".join(scanner.compile_errors))
            summary = scanner.scan_paths(
                paths, max_file_size=size, cancel_event=self._cancel_event, progress=progress
            )
            if include:
                extra = scanner.scan_processes(
                    psutil.pids(), max_file_size=size, cancel_event=self._cancel_event, progress=progress
                )
                known = {(m.rule, m.file) for m in summary.matches}
                summary.matches.extend(m for m in extra.matches if (m.rule, m.file) not in known)
                summary.files_scanned += extra.files_scanned
                summary.errors.extend(extra.errors)
                summary.duration_seconds += extra.duration_seconds
            return summary

        self.scan_button.setEnabled(False)
        self.register_button.setEnabled(False)
        self.progress.setVisible(True)
        self.status.setText(t("Compiling rules and scanning…"))
        self.cancel_button.setEnabled(True)
        Task.launch(
            work,
            self._done,
            self._failed,
            cancel_event=self._cancel_event,
            on_progress=self._on_progress,
            on_cancelled=self._cancelled,
        )

    def _on_progress(self, phase: str, current: int, total: int) -> None:
        name = t(phase.capitalize())
        self.progress.setRange(0, max(total, 1))
        self.progress.setValue(current)
        self.progress.setFormat(f"{name}: {current}" + (f"/{total}" if total else ""))
        self.status.setText(t("{phase}: {current}/{total}", phase=name, current=current, total=total))

    def _cancel(self) -> None:
        if not self.cancel_button.isEnabled():
            return
        self._cancel_event.set()
        self.cancel_button.setEnabled(False)
        self.status.setText(t("Cancelling…"))

    def _cancelled(self) -> None:
        self.scan_button.setEnabled(True)
        self.register_button.setEnabled(False)
        self.cancel_button.setEnabled(False)
        self.progress.setVisible(False)
        self.matches = []
        self.table.set_rows([])
        self.status.setText(t("Scan cancelled."))

    def _failed(self, error) -> None:
        self.scan_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self.progress.setVisible(False)
        self.matches = []
        self.table.set_rows([])
        self.status.setText(t("The scan failed."))
        toast(self, t("YARA: {error}", error=str(error)), "error")

    def _done(self, summary) -> None:
        self.scan_button.setEnabled(True)
        self.progress.setVisible(False)
        self.matches = summary.matches
        self.register_button.setEnabled(bool(self.matches))
        rows = []
        for match in self.matches[:2000]:
            text, rank = severity_cells(_severity(match))
            rows.append({"key": f"{match.namespace}|{match.rule}|{match.file}", "data": match,
                         "cells": [text, match.rule, match.file, ", ".join(match.tags), len(match.offsets)],
                         "sort": [rank, None, None, None, len(match.offsets)]})
        self.table.set_rows(rows)
        shown = t(" (showing the first 2000)") if len(self.matches) > 2000 else ""
        self.status.setText(t("{count} match(es){shown} in {files} files · {errors} warning(s) · {duration:.1f} s",
                             count=len(self.matches), shown=shown, files=summary.files_scanned,
                             errors=len(summary.errors), duration=summary.duration_seconds))
        self.status.setToolTip("\n".join(summary.errors[:30]))

    def _show(self, match) -> None:
        if match is None:
            self.panel.clear()
            return
        panel = self.panel
        panel.start(match.rule, match.file)
        panel.severity(_severity(match))
        panel.add(row(button(t("Register alert"), lambda: self._register([match]), "primary"),
                      button(t("Copy path"), lambda: copy_text(self, match.file)), stretch=True))
        panel.section(t("Rule"))
        panel.pairs([(t("Rule file"), match.namespace), (t("Tags"), ", ".join(match.tags) or "-"),
                     *[(str(k), str(v)) for k, v in match.meta.items()]])
        panel.section(t("Strings ({count})", count=len(match.strings)))
        panel.code("\n".join(f"0x{offset:08x}  {name}" for offset, name in match.strings[:500])
                   or t("Rule based on condition only."), 220)

    def _register(self, matches: list) -> None:
        try:
            for match in matches:
                names = ", ".join(dict.fromkeys(name for _, name in match.strings)) or "-"
                self.db.record_alert(
                    category="yara", severity=_severity(match), title=f"YARA: {match.rule}",
                    description=(f"{t('File')}: {match.file}\n{t('Tags')}: {', '.join(match.tags) or '-'}\n"
                                 f"Meta: {json.dumps(match.meta, ensure_ascii=False, default=str)}\nStrings: {names}"),
                    source="yara", location=match.file, dedupe_key=f"yara:{match.rule}:{match.file}",
                    data={"namespace": match.namespace, "offsets": match.offsets[:100]})
        except Exception as exc:
            toast(self, t("Failed to register: {error}", error=str(exc)), "error")
            return
        self.data_changed.emit()
        toast(self, t("{count} alert(s) registered.", count=len(matches)))