"""Investigation cases, notes, alert assignment and case workflow."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QFormLayout, QInputDialog, QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit,
    QSplitter, QTabWidget, QVBoxLayout, QWidget,
)

from ...core.i18n import t
from ..widgets import (
    SEVERITY_PILLS, Card, DataTable, DetailPanel, button, confirm, label, local_time, row, severity_cells, toast,
)
from .base import Page


class NewInvestigationDialog(QDialog):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(t("New investigation"))
        self.resize(540, 300)
        layout = QVBoxLayout(self)
        self.name = QLineEdit()
        self.name.setPlaceholderText(t("E.g. Web server incident — December"))
        self.description = QPlainTextEdit()
        self.description.setPlaceholderText(t("Scope, authorization and hypotheses"))
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.addRow(t("Name"), self.name)
        form.addRow(t("Description"), self.description)
        layout.addLayout(form)
        buttons = QDialogButtonBox()
        create = buttons.addButton(t("Create"), QDialogButtonBox.ButtonRole.AcceptRole)
        create.setObjectName("primary")
        buttons.addButton(t("Cancel"), QDialogButtonBox.ButtonRole.RejectRole)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def accept(self) -> None:
        if not self.name.text().strip():
            toast(self, t("Enter a name."), "warning")
            return
        super().accept()


class InvestigationPage(Page):
    key = "investigation"
    title = "Investigations"
    subtitle = "Organize cases, assign alerts and record notes."

    UNASSIGNED = 0

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self.current_id = self.UNASSIGNED
        self._build_ui()

    def _build_ui(self) -> None:
        self.add_action(button(t("New investigation"), self.new_case, "primary"))
        splitter = QSplitter()
        left = Card(t("Cases"))
        self.cases = QListWidget()
        self.cases.currentItemChanged.connect(self._case_changed)
        left.body.addWidget(self.cases)

        right = QWidget()
        layout = QVBoxLayout(right)
        layout.setContentsMargins(0, 0, 0, 0)
        self.case_title = label("", "detailTitle", wrap=True)
        self.delete_case_button = button(t("Delete case"), self._delete_case, "danger")
        layout.addLayout(row((self.case_title, 1), self.delete_case_button))
        self.case_description = label("", "muted", wrap=True, select=True)
        layout.addWidget(self.case_description)

        self.tabs = QTabWidget()
        alerts = QWidget()
        alerts_layout = QVBoxLayout(alerts)
        alerts_layout.setContentsMargins(0, 10, 0, 0)
        self.assign_button = button(t("Assign to case"), self._assign, "primary")
        self.unassign_button = button(t("Remove from case"), self._unassign)
        self.delete_alert_button = button(t("Delete alert"), self._delete_alert, "danger")
        self.target = label("", "small")
        alerts_layout.addLayout(row((self.target, 1), self.assign_button, self.unassign_button, self.delete_alert_button))
        split = QSplitter(Qt.Orientation.Vertical)
        self.alerts = DataTable([t("Severity"), t("Category"), t("Title"), t("Last seen"), t("Times")],
                                [100, 140, 360, 150, 60], stretch=2, pills={0: SEVERITY_PILLS},
                                sort=(0, Qt.SortOrder.DescendingOrder), empty=t("No alerts here."))
        self.alerts.selected.connect(self._show_alert)
        self.detail = DetailPanel(t("Select an alert to read the full description."))
        split.addWidget(self.alerts)
        split.addWidget(self.detail)
        split.setSizes([320, 230])
        alerts_layout.addWidget(split, 1)

        notes = QWidget()
        notes_layout = QVBoxLayout(notes)
        notes_layout.setContentsMargins(0, 10, 0, 0)
        self.note_input = QPlainTextEdit()
        self.note_input.setPlaceholderText(t("New note: observed facts, hypotheses, next steps…"))
        self.note_input.setFixedHeight(90)
        notes_layout.addWidget(self.note_input)
        self.delete_note_button = button(t("Delete note"), self._delete_note, "danger")
        notes_layout.addLayout(row(button(t("Add note"), self._add_note, "primary"), self.delete_note_button, stretch=True))
        self.notes = DataTable([t("When"), t("Note")], [160], stretch=1, sort=(0, Qt.SortOrder.DescendingOrder),
                               empty=t("No notes recorded."))
        self.notes.selected.connect(self._show_note)
        self.note_view = QPlainTextEdit()
        self.note_view.setReadOnly(True)
        self.note_view.setFixedHeight(130)
        notes_layout.addWidget(self.notes, 1)
        notes_layout.addWidget(self.note_view)
        self.tabs.addTab(alerts, t("Alerts"))
        self.tabs.addTab(notes, t("Notes"))
        layout.addWidget(self.tabs, 1)

        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setSizes([260, 900])
        splitter.setChildrenCollapsible(False)
        self.content.addWidget(splitter, 1)

    def activate(self) -> None:
        self._load_cases()

    def _cases_rows(self):
        return self.db.list_investigations()

    def _load_cases(self) -> None:
        self.cases.blockSignals(True)
        self.cases.clear()
        unassigned = len(self.db.list_alerts(unassigned_only=True, limit=10000))
        entries = [(self.UNASSIGNED, f"{t('Inbox')}  ({unassigned})")]
        entries += [(int(c["id"]), c["name"]) for c in self._cases_rows()]
        ids = [identifier for identifier, _ in entries]
        if self.current_id not in ids:
            self.current_id = ids[1] if len(ids) > 1 else self.UNASSIGNED
        for identifier, text in entries:
            item = QListWidgetItem(text)
            item.setData(Qt.ItemDataRole.UserRole, identifier)
            item.setToolTip(text)
            self.cases.addItem(item)
            if identifier == self.current_id:
                self.cases.setCurrentItem(item)
        self.cases.blockSignals(False)
        self._load_case()

    def _case_changed(self, current, _previous) -> None:
        if current is not None:
            self.current_id = current.data(Qt.ItemDataRole.UserRole)
            self.note_input.clear()
            self._load_case()

    def _load_case(self) -> None:
        case = self.db.get_investigation(self.current_id) if self.current_id else None
        inbox = case is None
        self.case_title.setText(t("Inbox") if inbox else case["name"])
        self.case_description.setText(
            t("Alerts without a case yet. Select a case on the left to organize notes.") if inbox else
            f"{case['description'] or t('No description.')}\n{t('Created at {time}', time=local_time(case['created_at']))}")
        self.delete_case_button.setVisible(not inbox)
        self.tabs.setTabVisible(1, not inbox)
        self.unassign_button.setVisible(not inbox)
        self.assign_button.setVisible(inbox)
        cases = self._cases_rows()
        self.target.setText(f"{t('Assign goes to:')} {cases[0]['name']}" if inbox and cases else
                            (t("Create a case to assign alerts.") if inbox else ""))
        rows = self.db.list_alerts(unassigned_only=True, limit=2000) if inbox else \
            self.db.list_alerts(investigation_id=self.current_id, limit=2000)
        specs = []
        for a in rows:
            text, rank = severity_cells(a["severity"])
            specs.append({"key": a["id"], "data": a["id"],
                          "cells": [text, t(a["category"]), a["title"], local_time(a["last_seen"]), a["occurrences"]],
                          "sort": [rank, None, None, a["last_seen"], a["occurrences"]]})
        self.alerts.set_rows(specs)
        self.tabs.setTabText(0, f"{t('Alerts')} ({len(specs)})")
        notes = [] if inbox else self.db.list_notes(self.current_id)
        self.notes.set_rows([{"key": n["id"], "data": n, "cells": [local_time(n["created_at"]), n["body"]],
                              "sort": [n["id"]]} for n in notes])
        self.tabs.setTabText(1, f"{t('Notes')} ({len(notes)})")
        if self.notes.current_data() is None:
            self.note_view.clear()
        self._show_alert(self.alerts.current_data())
        self.delete_note_button.setEnabled(self.notes.current_data() is not None)

    def _show_alert(self, alert_id) -> None:
        alert = self.db.get_alert(alert_id) if alert_id is not None else None
        for item in (self.assign_button, self.unassign_button, self.delete_alert_button):
            item.setEnabled(alert is not None)
        if self.current_id == self.UNASSIGNED:
            self.assign_button.setEnabled(alert is not None and bool(self._cases_rows()))
        if alert is None:
            self.detail.clear()
            return
        self.detail.start(alert["title"])
        self.detail.severity(alert["severity"])
        self.detail.pairs([(t("Source"), t(alert["source"])), (t("Location"), alert["location"] or "-"),
                           (t("PID"), alert["process_pid"] or "-"), (t("First seen"), local_time(alert["created_at"])),
                           (t("Last seen"), local_time(alert["last_seen"]))])
        self.detail.code(alert["description"], 150)

    def _assign(self) -> None:
        alert_id, cases = self.alerts.current_data(), self._cases_rows()
        if alert_id is None or not cases:
            return
        names = [c["name"] for c in cases]
        name = names[0]
        if len(names) > 1:
            name, ok = QInputDialog.getItem(self, t("Assign alert"), t("Investigation:"), names, 0, False)
            if not ok:
                return
        case = cases[names.index(name)]
        self.db.assign_alert(alert_id, case["id"])
        self.db.touch_investigation(case["id"])
        self._changed()
        toast(self, t('Alert assigned to "{name}".', name=name))

    def _unassign(self) -> None:
        if self.alerts.current_data() is not None:
            self.db.assign_alert(self.alerts.current_data(), None)
            self._changed()

    def _delete_alert(self) -> None:
        alert_id = self.alerts.current_data()
        if alert_id is not None and confirm(self, t("Delete alert"), t("Delete this alert permanently?")):
            self.db.delete_alert(alert_id)
            self._changed()

    def _changed(self) -> None:
        self._load_cases()
        self.data_changed.emit()

    def _show_note(self, note) -> None:
        self.note_view.setPlainText(note["body"] if note is not None else "")
        self.delete_note_button.setEnabled(note is not None)

    def _add_note(self) -> None:
        body = self.note_input.toPlainText().strip()
        if not body or not self.current_id:
            toast(self, t("Write the note before adding."), "warning")
            return
        try:
            note_id = self.db.add_note(self.current_id, body)
        except Exception as exc:
            toast(self, t("Failed to save note: {error}", error=str(exc)), "error")
            return
        self.note_input.clear()
        self._load_cases()
        self.notes.select_key(note_id)

    def _delete_note(self) -> None:
        note = self.notes.current_data()
        if note is not None and confirm(self, t("Delete note"), t("Delete this note permanently?")):
            self.db.delete_note(note["id"])
            self._load_cases()

    def new_case(self) -> None:
        dialog = NewInvestigationDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self.current_id = self.db.create_investigation(dialog.name.text(), dialog.description.toPlainText())
        except Exception as exc:
            message = t("An investigation with this name already exists.") if "UNIQUE" in str(exc) else str(exc)
            toast(self, message, "error")
            return
        self._changed()

    def _delete_case(self) -> None:
        if self.current_id and confirm(self, t("Delete investigation"),
                                       t("Delete the case and its notes? Alerts return to the inbox.")):
            self.db.delete_investigation(self.current_id)
            self.current_id = self.UNASSIGNED
            self._changed()