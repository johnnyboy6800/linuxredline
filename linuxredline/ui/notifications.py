"""Read-only notification history dialog."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from ..core.i18n import t
from .theme import SEVERITY_LABELS
from .widgets import confirm, toast, utc_time


class NotificationsDialog(QDialog):
    def __init__(self, database, parent=None) -> None:
        super().__init__(parent)
        self.database = database
        self.setWindowTitle(t("Notification history"))
        self.resize(900, 560)
        layout = QVBoxLayout(self)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels([t("When (UTC)"), t("Category"), t("Severity"), t("Title"), t("Occurrences")])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.cellClicked.connect(lambda _row, _column: self._show_details())
        layout.addWidget(self.table)

        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setMinimumHeight(140)
        layout.addWidget(self.details)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        clear = QPushButton(t("Clear history"))
        clear.clicked.connect(self._clear)
        layout.addWidget(clear)
        layout.addWidget(buttons)
        self.reload()

    def reload(self) -> None:
        records = self.database.list_notifications(limit=200)
        self.table.setRowCount(len(records))
        for row, record in enumerate(records):
            values = [
                utc_time(record["last_seen"]),
                t(record["category"]),
                t(SEVERITY_LABELS.get(record["severity"], record["severity"])),
                record["title"],
                str(record["occurrences"]),
            ]
            for column, value in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(value))
        if records:
            self.table.selectRow(0)
            self._show_details()
        else:
            self.details.setPlainText(t("No notifications recorded."))

    def _show_details(self) -> None:
        row = self.table.currentRow()
        records = self.database.list_notifications(limit=200)
        if not (0 <= row < len(records)):
            self.details.clear()
            return
        record = records[row]
        lines = [
            f"{t('Category')}: {t(record['category'])}",
            f"{t('Severity')}: {t(SEVERITY_LABELS.get(record['severity'], record['severity']))}",
            f"{t('Title')}: {record['title']}",
            f"{t('Created at (UTC)')}: {record['created_at']}",
            f"{t('Last occurrence (UTC)')}: {record['last_seen']}",
            f"{t('Occurrences')}: {record['occurrences']}",
            "",
            t("Message:"),
            str(record["body"] or ""),
        ]
        self.details.setPlainText("\n".join(lines))

    def _clear(self) -> None:
        if confirm(self, t("Clear notifications"), t("Remove the entire notification history?")):
            self.database.clear_notifications()
            self.reload()
            toast(self, t("Notification history cleared."))