"""First-run setup wizard (optional integrations can be skipped)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWizard,
    QWizardPage,
)

from ..core.i18n import t
from ..core.onboarding import complete_onboarding, first_run_checks
from ..config import Config
from . import theme
from .widgets import label, row


def _page(title: str, subtitle: str) -> tuple[QWizardPage, QVBoxLayout]:
    page = QWizardPage()
    page.setTitle(title)
    page.setSubTitle(subtitle)
    layout = QVBoxLayout(page)
    return page, layout


def _check_table(checks: list[dict]) -> QTableWidget:
    table = QTableWidget(len(checks), 3)
    table.setHorizontalHeaderLabels([t("Component"), t("Status"), t("Detail")])
    table.verticalHeader().setVisible(False)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    for row, check in enumerate(checks):
        table.setItem(row, 0, QTableWidgetItem(t(str(check["name"]))))
        status = QTableWidgetItem(t("OK") if check["ok"] else t("Warning"))
        status.setForeground(theme_ok(check["ok"]))
        table.setItem(row, 1, status)
        table.setItem(row, 2, QTableWidgetItem(_detail(str(check["detail"]))))
    table.setColumnWidth(0, 220)
    table.setColumnWidth(1, 110)
    table.setColumnWidth(2, 420)
    return table


def theme_ok(ok: bool) -> QColor:
    return QColor(theme.GREEN if ok else theme.ORANGE)


def _detail(text: str) -> str:
    if text.startswith("version "):
        return t("version {version}", version=text.removeprefix("version "))
    return t(text)


class OnboardingDialog(QWizard):
    def __init__(self, config: Config, parent=None) -> None:
        super().__init__(parent)
        self.config = config
        self.setWindowTitle(t("LinuxRedline — first-run setup"))
        self.resize(760, 620)
        self.checks = first_run_checks(config)
        self._build()

    def _build(self) -> None:

        welcome, layout = _page(
            t("Welcome to LinuxRedline"),
            t("Quick setup to start a digital investigation safely."),
        )
        layout.addWidget(label(t("LinuxRedline collects read-only host information, records hashes and signatures "
                                "and keeps an auditable history."), "body", wrap=True))
        layout.addSpacing(12)
        for text in (
            t("• Check dependencies and permissions without changing the system."),
            t("• Choose the investigations folder and the monitored directories."),
            t("• Threat-intelligence keys are optional; you can skip."),
        ):
            layout.addWidget(label(text, "body", wrap=True))
        layout.addStretch(1)

        dependencies, layout = _page(t("Dependency check"), t("Libraries required by the application."))
        layout.addWidget(_check_table([c for c in self.checks if c["name"] in {
            "PySide6", "psutil", "yara", "cryptography", "jinja2"
        }]))
        layout.addStretch(1)

        permissions, layout = _page(t("Permission check"), t("Data and investigation folders must be writable."))
        layout.addWidget(_check_table([c for c in self.checks if c["name"] not in {
            "PySide6", "psutil", "yara", "cryptography", "jinja2"
        }]))
        layout.addWidget(label(t("The application does not require root. If a folder is not writable, choose another "
                                "or adjust the system permissions."), "small", wrap=True))
        layout.addStretch(1)

        investigation, layout = _page(t("Investigation directory"), t("Where metadata and cases will be organized."))
        self.investigation = QLineEdit(str(self.config.get("investigation_dir") or
                                         Path.home() / "LinuxRedline" / "Investigations"))
        browse = QPushButton(t("Browse…"))
        browse.clicked.connect(lambda: self._choose_directory(self.investigation))
        form = QFormLayout()
        form.addRow(t("Folder"), row((self.investigation, 1), browse))
        layout.addLayout(form)
        layout.addWidget(label(t("The folder will be created if it does not exist. Evidence remains in "
                                "Settings → Local data."), "small", wrap=True))
        layout.addStretch(1)

        monitoring, layout = _page(t("Monitoring"), t("Watched directories and sampling interval."))
        self.monitor_dirs = QLineEdit(", ".join(str(path) for path in self.config.get("monitor_dirs", [])))
        self.interval = QSpinBox()
        self.interval.setRange(1, 60)
        self.interval.setValue(max(1, int(self.config.get("monitor_interval_ms", 2000)) // 1000))
        form = QFormLayout()
        form.addRow(t("Directories (comma)"), self.monitor_dirs)
        form.addRow(t("Interval (seconds)"), self.interval)
        layout.addLayout(form)
        layout.addWidget(label(t("Live monitoring can be started later on the Live monitor page."),
                              "small", wrap=True))
        layout.addStretch(1)

        threats, layout = _page(t("Threat intelligence (optional)"), t("External lookups only for IPs, with explicit authorization."))
        self.vt_key, self.abuse_key = QLineEdit(), QLineEdit()
        for field in (self.vt_key, self.abuse_key):
            field.setEchoMode(QLineEdit.EchoMode.Password)
        self.vt_key.setText(str(self.config.get("virustotal_api_key", "")))
        self.abuse_key.setText(str(self.config.get("abuseipdb_api_key", "")))
        self.allow = QCheckBox(t("Authorize external lookups for the selected IP"))
        self.allow.setChecked(bool(self.config.get("allow_external_lookup")))
        form = QFormLayout()
        form.addRow(t("VirusTotal key"), self.vt_key)
        form.addRow(t("AbuseIPDB key"), self.abuse_key)
        form.addRow("", self.allow)
        layout.addLayout(form)
        layout.addWidget(label(t("You can skip this step. Without keys, local operation continues normally."),
                              "small", wrap=True))
        layout.addStretch(1)

        final, layout = _page(t("Confirmation"), t("Review the items before saving the configuration."))
        self.summary = label("", "body", wrap=True)
        layout.addWidget(self.summary)
        layout.addWidget(label(t("No API key is required. The configuration will be saved with 0600 permissions."),
                              "small", wrap=True))
        layout.addStretch(1)
        self._update_summary()

        self.currentIdChanged.connect(lambda _id: self._update_summary())
        self.addPage(welcome)
        self.addPage(dependencies)
        self.addPage(permissions)
        self.addPage(investigation)
        self.addPage(monitoring)
        self.addPage(threats)
        self.addPage(final)
        self.button(QWizard.WizardButton.NextButton).setText(t("Next"))
        self.button(QWizard.WizardButton.BackButton).setText(t("Back"))
        self.button(QWizard.WizardButton.FinishButton).setText(t("Finish"))

    def _choose_directory(self, field: QLineEdit) -> None:
        chosen = QFileDialog.getExistingDirectory(self, t("Investigation directory"), field.text())
        if chosen:
            field.setText(chosen)

    def _update_summary(self) -> None:
        intelligence = t("enabled") if self.allow.isChecked() else t("optional / not authorized")
        self.summary.setText(
            f"{t('Investigations')}: {self.investigation.text() or t('not set')}\n"
            f"{t('Monitoring')}: {self.monitor_dirs.text() or t('default')} ({self.interval.value()} s)\n"
            f"{t('Threat intelligence')}: {intelligence}"
        )

    def accept(self) -> None:  # noqa: A003 - Qt API
        try:
            directories = [part.strip() for part in self.monitor_dirs.text().split(",") if part.strip()]
            complete_onboarding(
                self.config,
                self.investigation.text().strip(),
                directories or ["/tmp", "/var/tmp"],
                self.interval.value() * 1000,
                self.vt_key.text(),
                self.abuse_key.text(),
                self.allow.isChecked(),
            )
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, t("Configuration failed"), str(exc))
            return
        super().accept()