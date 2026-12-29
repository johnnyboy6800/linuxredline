"""Application settings, API keys and local data paths."""

from __future__ import annotations

import copy
import getpass
from pathlib import Path

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QKeySequence, QShortcut
from PySide6.QtWidgets import QCheckBox, QComboBox, QFormLayout, QLineEdit, QSpinBox

from ...config import DATA_DIR, DEFAULT_CONFIG
from ...core.i18n import LANGUAGES, t
from ..widgets import Card, PathList, button, confirm, label, row, toast
from .base import Page


def _spin(low: int, high: int, suffix: str, step: int = 1) -> QSpinBox:
    box = QSpinBox()
    box.setRange(low, high)
    box.setSuffix(suffix)
    box.setSingleStep(step)
    box.setFixedWidth(150)
    return box


def _split(text: str) -> list[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


class SettingsPage(Page):
    key = "settings"
    title = "Settings"
    subtitle = "Refresh intervals, scan scope, API keys and data locations."
    scrollable = True
    saved = Signal()
    language_changed = Signal(str)

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self._build_ui()
        self._load()

    def _form(self, title: str) -> QFormLayout:
        card = Card(title)
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.setHorizontalSpacing(18)
        form.setVerticalSpacing(10)
        card.body.addLayout(form)
        self.content.addWidget(card)
        return form

    def _build_ui(self) -> None:
        self.add_action(button(t("Restore defaults"), self._reset, "danger"))
        self.add_action(button(t("Save changes"), self._save, "primary", "Ctrl+S"))
        shortcut = QShortcut(QKeySequence("Ctrl+S"), self, self._save)
        shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)

        form = self._form(t("Interface"))
        self.language = QComboBox()
        for code, name in LANGUAGES.items():
            self.language.addItem(name, code)
        self.language.setCurrentIndex(max(0, self.language.findData(self.config.get("language"))))
        form.addRow(t("Language"), row(self.language, stretch=True))
        form.addRow("", label(t("Applies immediately."), "small", wrap=True))

        form = self._form(t("Update"))
        self.dashboard = _spin(2000, 60000, " ms", 1000)
        self.processes = _spin(1000, 10000, " ms", 500)
        self.interval = _spin(1, 60, " s")
        form.addRow(t("Overview"), row(self.dashboard, stretch=True))
        form.addRow(t("Processes"), row(self.processes, stretch=True))
        form.addRow(t("Live monitor"), row(self.interval, stretch=True))
        self.monitor_dirs = PathList([], directories_only=True)
        form.addRow(t("Watched directories"), self.monitor_dirs)

        form = self._form(t("File integrity"))
        self.integrity_paths = PathList([])
        self.exclusions = QLineEdit()
        self.integrity_max = _spin(1, 2048, " MB")
        form.addRow(t("Paths"), self.integrity_paths)
        form.addRow(t("Exclusions (comma separated)"), self.exclusions)
        form.addRow(t("Maximum size"), row(self.integrity_max, stretch=True))

        form = self._form(t("YARA"))
        self.yara_rules = QLineEdit()
        self.yara_paths = QLineEdit()
        self.yara_max = _spin(1, 2048, " MB")
        self.yara_timeout = _spin(1, 300, " s")
        self.yara_processes = QCheckBox(t("Include process executables"))
        form.addRow(t("Rules directory"), self.yara_rules)
        form.addRow(t("Targets (comma separated)"), self.yara_paths)
        form.addRow(t("Maximum size"), row(self.yara_max, stretch=True))
        form.addRow(t("Timeout per file"), row(self.yara_timeout, stretch=True))
        form.addRow("", self.yara_processes)

        form = self._form(t("Threat intelligence (optional)"))
        self.vt_key, self.abuse_key = QLineEdit(), QLineEdit()
        for field in (self.vt_key, self.abuse_key):
            field.setEchoMode(QLineEdit.EchoMode.Password)
        self.allow = QCheckBox(t("Authorize external lookups for the selected IP"))
        form.addRow(t("VirusTotal key"), self.vt_key)
        form.addRow(t("AbuseIPDB key"), self.abuse_key)
        form.addRow("", self.allow)
        form.addRow("", label(t("Keys are stored in config.json with 0600 permission, unencrypted. "
                              "Each lookup asks for confirmation."), "small", wrap=True))

        form = self._form(t("Identification and signing"))
        self.analyst = QLineEdit()
        self.key_path = QLineEdit()
        self.key_path.setReadOnly(True)
        form.addRow(t("Responsible analyst"), self.analyst)
        form.addRow(t("Ed25519 key (PEM)"), self.key_path)
        form.addRow(
            "",
            label(
                t("The private key is generated automatically on first use and stored with 0600 permission. "
                  "Each manifest embeds the public key, allowing the package to be verified on another machine."),
                "small",
                wrap=True,
            ),
        )

        form = self._form(t("Local data"))
        self.db_path, self.evidence, self.reports = QLineEdit(), QLineEdit(), QLineEdit()
        self.db_path.setReadOnly(True)
        form.addRow(t("SQLite database"), self.db_path)
        form.addRow(t("Evidence"), self.evidence)
        form.addRow(t("Reports"), self.reports)
        form.addRow("", row(button(t("Open data directory"),
                                   lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(DATA_DIR)))), stretch=True))
        self.content.addWidget(label(t("Configuration: {path}", path=self.config.path), "small", select=True))
        self.content.addStretch(1)

    def _load(self) -> None:
        get = self.config.get
        self.dashboard.setValue(int(get("dashboard_refresh_ms")))
        self.processes.setValue(int(get("process_refresh_ms")))
        self.interval.setValue(max(1, int(get("monitor_interval_ms")) // 1000))
        self.monitor_dirs.set_paths(get("monitor_dirs"))
        self.integrity_paths.set_paths(get("integrity_paths"))
        self.exclusions.setText(", ".join(get("integrity_exclusions")))
        self.integrity_max.setValue(max(1, int(get("integrity_max_file_size")) >> 20))
        self.yara_rules.setText(get("yara_rules_dir"))
        self.yara_paths.setText(", ".join(get("yara_paths")))
        self.yara_max.setValue(max(1, int(get("yara_max_file_size")) >> 20))
        self.yara_timeout.setValue(int(get("yara_timeout_seconds")))
        self.yara_processes.setChecked(bool(get("scan_process_executables")))
        self.vt_key.setText(get("virustotal_api_key"))
        self.abuse_key.setText(get("abuseipdb_api_key"))
        self.allow.setChecked(bool(get("allow_external_lookup")))
        self.analyst.setText(get("analyst") or getpass.getuser())
        self.key_path.setText(get("signing_key_path") or str(DATA_DIR / "keys" / "manifest-signing.pem"))
        self.db_path.setText(str(self.db.path))
        self.evidence.setText(get("evidence_dir"))
        self.reports.setText(get("report_dir"))
        self.language.setCurrentIndex(max(0, self.language.findData(get("language") or "en")))

    def activate(self) -> None:
        self._load()  # other pages can change the same settings

    def _save(self) -> None:
        rules = Path(self.yara_rules.text().strip()).expanduser()
        if not self.yara_rules.text().strip() or not rules.is_dir():
            toast(self, t("The YARA rules directory does not exist."), "warning")
            return
        data = {
            "dashboard_refresh_ms": self.dashboard.value(),
            "process_refresh_ms": self.processes.value(),
            "monitor_interval_ms": self.interval.value() * 1000,
            "monitor_dirs": self.monitor_dirs.paths(),
            "integrity_paths": self.integrity_paths.paths(),
            "integrity_exclusions": _split(self.exclusions.text()),
            "integrity_max_file_size": self.integrity_max.value() << 20,
            "yara_rules_dir": str(rules),
            "yara_paths": _split(self.yara_paths.text()),
            "yara_max_file_size": self.yara_max.value() << 20,
            "yara_timeout_seconds": self.yara_timeout.value(),
            "scan_process_executables": self.yara_processes.isChecked(),
            "virustotal_api_key": self.vt_key.text().strip(),
            "abuseipdb_api_key": self.abuse_key.text().strip(),
            "allow_external_lookup": self.allow.isChecked(),
            "analyst": self.analyst.text().strip(),
            "signing_key_path": str(
                Path(self.key_path.text().strip() or DATA_DIR / "keys" / "manifest-signing.pem").expanduser()
            ),
            "evidence_dir": str(Path(self.evidence.text().strip() or DATA_DIR / "evidence").expanduser()),
            "report_dir": str(Path(self.reports.text().strip() or DATA_DIR / "reports").expanduser()),
            "language": self.language.currentData() or "en",
        }
        previous = dict(self.config.data)
        language_changed = data["language"] != previous.get("language")
        self.config.data.update(data)
        try:
            self.config.ensure_directories()
            self.config.save()
        except OSError as exc:
            self.config.data = previous
            toast(self, t("Failed to save: {error}", error=str(exc)), "error")
            return
        self.saved.emit()
        if language_changed:
            self.language_changed.emit(data["language"])
        else:
            toast(self, t("Settings saved."))

    def _reset(self) -> None:
        if not confirm(self, t("Restore defaults"), t("Restore all settings? API keys will be cleared.")):
            return
        old_language = self.config.get("language")
        self.config.data = copy.deepcopy(DEFAULT_CONFIG)
        try:
            self.config.save()
        except OSError as exc:
            toast(self, t("Failed to save: {error}", error=str(exc)), "error")
            return
        self._load()
        self.saved.emit()
        if self.language.currentData() != old_language:
            self.language_changed.emit(self.language.currentData())
        else:
            toast(self, t("Defaults restored."))