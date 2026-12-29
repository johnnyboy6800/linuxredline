"""File integrity baselines, verification and change reporting."""

from __future__ import annotations

import json
import threading
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFormLayout, QInputDialog, QLineEdit, QProgressBar, QSpinBox, QTabWidget

from ...core.i18n import t
from ...core.integrity import create_baseline, verify_baseline
from .. import theme
from ..widgets import Card, DataTable, PathList, Task, button, confirm, label, local_time, row, toast
from .base import Page

STATUS = {
    "modified": ("Modified", 5, theme.ACCENT), "missing": ("Removed", 4, theme.ORANGE),
    "added": ("Added", 3, theme.YELLOW), "metadata": ("Metadata", 2, theme.BLUE),
    "unverified": ("Unverified", 1, theme.MUTED),
}


def _status_pills() -> dict[str, str]:
    return {t(text): color for text, _rank, color in STATUS.values()}


class FileIntegrityPage(Page):
    key = "integrity"
    title = "File integrity"
    subtitle = "Create a SHA-256 baseline and verify what changed, appeared or disappeared."

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self._busy = False
        self._cancel_event = threading.Event()
        self._build_ui()
        self._load_baselines()

    def _build_ui(self) -> None:
        self.create_button = button(t("Create baseline"), self._create, "primary")
        self.verify_button = button(t("Verify selected"), self._verify)
        self.delete_button = button(t("Delete"), self._delete, "danger")
        self.cancel_button = button(t("Cancel"), self._cancel, "danger")
        self.cancel_button.setEnabled(False)
        for item in (self.delete_button, self.verify_button, self.create_button, self.cancel_button):
            self.add_action(item)
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        self.content.addWidget(self.progress)

        self.tabs = QTabWidget()
        baselines = Card()
        self.baselines = DataTable([t("Name"), t("Created"), t("Files"), t("Paths")], [260, 160, 90], stretch=3,
                                   empty=t('No baseline. Adjust the scope in the tab next to it and click "Create baseline".'))
        self.baselines.selected.connect(lambda _d: self._update_buttons())
        baselines.body.addWidget(self.baselines)

        scope = Card()
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.setVerticalSpacing(10)
        self.paths = PathList(self.config.get("integrity_paths", []), height=130)
        self.paths.changed.connect(self._persist)
        form.addRow(t("Paths"), self.paths)
        self.exclusions = QLineEdit()
        self.exclusions.setPlaceholderText("/proc, /sys, *.log")
        self.exclusions.editingFinished.connect(self._persist)
        form.addRow(t("Exclusions (comma)"), self.exclusions)
        self.max_size = QSpinBox()
        self.max_size.setRange(1, 2048)
        self.max_size.setSuffix(" MB")
        self.max_size.editingFinished.connect(self._persist)
        form.addRow(t("Maximum size"), row(self.max_size, stretch=True))
        scope.body.addLayout(form)
        scope.body.addStretch(1)

        results = Card()
        self.summary = label(t("No verification performed."), "muted", wrap=True)
        results.body.addLayout(row((self.summary, 1), button(t("Export CSV"), lambda: self.results.export_csv())))
        self.results = DataTable([t("Status"), t("Path"), t("Size"), t("SHA-256"), t("Details")], [130, 360, 90, 120],
                                stretch=4, sort=(0, Qt.SortOrder.DescendingOrder),
                                empty=t("No changes to show."), pills={0: _status_pills()})
        results.body.addWidget(self.results)
        self.tabs.addTab(baselines, t("Baselines"))
        self.tabs.addTab(scope, t("Next baseline scope"))
        self.tabs.addTab(results, t("Verification results"))
        self.content.addWidget(self.tabs, 1)
        self._load_scope()

    def _load_scope(self) -> None:
        self.paths.set_paths(self.config.get("integrity_paths", []))
        self.exclusions.setText(", ".join(self.config.get("integrity_exclusions", [])))
        self.max_size.setValue(max(1, int(self.config.get("integrity_max_file_size", 50 << 20)) >> 20))

    def settings_changed(self) -> None:
        self._load_scope()

    def activate(self) -> None:
        self._load_baselines()

    def _settings(self):
        exclusions = [p.strip() for p in self.exclusions.text().split(",") if p.strip()]
        return self.paths.paths(), exclusions, self.max_size.value() << 20

    def _persist(self) -> None:
        paths, exclusions, size = self._settings()
        self.config.set("integrity_paths", paths)
        self.config.set("integrity_exclusions", exclusions)
        self.config.set("integrity_max_file_size", size)
        try:
            self.config.save()
        except OSError as exc:
            toast(self, t("Could not save scope: {error}", error=str(exc)), "error")

    def _load_baselines(self) -> None:
        rows = []
        for b in self.db.list_baselines():
            rows.append({"key": b["id"], "data": b,
                         "cells": [b["name"], local_time(b["created_at"]), b["file_count"],
                                   ", ".join(json.loads(b["paths_json"]))],
                         "sort": [None, b["created_at"], b["file_count"]]})
        self.baselines.set_rows(rows)
        if rows and self.baselines.current_key() is None:
            self.baselines.selectRow(0)
        self._update_buttons()

    def _update_buttons(self) -> None:
        selected = self.baselines.current_data() is not None
        self.create_button.setEnabled(not self._busy)
        self.verify_button.setEnabled(selected and not self._busy)
        self.delete_button.setEnabled(selected and not self._busy)
        self.cancel_button.setEnabled(self._busy)

    def _start(self, function, done, cancel_event=None) -> None:
        self._busy = True
        self._update_buttons()
        self.progress.setRange(0, 0)
        self.progress.setVisible(True)
        Task.launch(
            function,
            done,
            self._failed,
            self._progress,
            cancel_event=cancel_event,
            on_cancelled=self._cancelled,
        )

    def _progress(self, phase: str, current: int, total: int) -> None:
        self.progress.setRange(0, total)
        self.progress.setValue(current)
        self.progress.setFormat(f"{t(phase.capitalize())}: {current}" + (f" / {total}" if total else t(" files")))

    def _finish(self) -> None:
        self._busy = False
        self.progress.setVisible(False)
        self.cancel_button.setEnabled(False)
        self._update_buttons()

    def _failed(self, error) -> None:
        self._finish()
        self.cancel_button.setEnabled(False)
        toast(self, t("Integrity failed: {error}", error=str(error)), "error")

    def _cancel(self) -> None:
        if not self.cancel_button.isEnabled():
            return
        self._cancel_event.set()
        self.cancel_button.setEnabled(False)
        self.progress.setFormat(t("Cancelling…"))

    def _cancelled(self) -> None:
        self._finish()
        self.cancel_button.setEnabled(False)
        toast(self, t("Integrity operation cancelled."), "warning")

    def _create(self) -> None:
        paths, exclusions, size = self._settings()
        if not paths:
            toast(self, t("Add at least one path to the scope."), "warning")
            return
        name, ok = QInputDialog.getText(self, t("New baseline"), t("Name:"), text=f"baseline-{datetime.now():%Y%m%d-%H%M%S}")
        if not ok:
            return
        self._persist()
        self._cancel_event = threading.Event()
        self._start(
            lambda progress: create_baseline(
                self.db, name, paths, exclusions, size, progress, cancel_event=self._cancel_event
            ),
            self._created,
        )

    def _created(self, result: dict) -> None:
        self._finish()
        self._load_baselines()
        self.baselines.select_key(result["baseline_id"])
        self.tabs.setCurrentIndex(0)
        toast(self, t('Baseline "{name}" created with {count} files. Skipped: {large} large, {symlinks} symlinks; {errors} errors.',
                      name=result["name"], count=result["file_count"], large=result["skipped_large"],
                      symlinks=result["skipped_symlinks"], errors=len(result["errors"])))

    def _verify(self) -> None:
        baseline = self.baselines.current_data()
        if baseline is None:
            return
        identifier = baseline["id"]
        self._cancel_event = threading.Event()
        self._start(
            lambda progress: verify_baseline(
                self.db, identifier, progress, cancel_event=self._cancel_event
            ),
            self._verified,
        )

    def _verified(self, result: dict) -> None:
        self._finish()
        counts = result["counts"]
        rows = []
        for change in result["changes"]:
            label_text, rank, _ = STATUS[change.status]
            name = t(label_text)
            old, new = change.old, change.new
            record = new or old
            if change.status == "modified":
                detail = t("content changed: {old} → {new} (mtime {mtime})",
                           old=old.sha256[:12], new=new.sha256[:12], mtime=new.mtime)
            elif change.status == "metadata":
                detail = t("mode {old} → {new}, owner {uid}:{gid} → {nuid}:{ngid}",
                           old=format(old.mode, "o"), new=format(new.mode, "o"),
                           uid=old.uid, gid=old.gid, nuid=new.uid, ngid=new.gid)
            elif change.status == "added":
                detail = t("new file (mtime {mtime})", mtime=new.mtime)
            elif change.status == "missing":
                detail = t("no longer exists")
            else:
                detail = t("exists but could not be read (permission or size)")
            rows.append({"key": change.path, "cells": [name, change.path, f"{record.size:,}".replace(",", "."),
                                                       change.hash_prefix, detail],
                         "sort": [rank, None, record.size]})
        self.results.set_rows(rows)
        parts = [t("{count} modified", count=counts["modified"]), t("{count} added", count=counts["added"]),
                 t("{count} removed", count=counts["missing"]),
                 t("{count} metadata changed", count=counts["metadata"]),
                 t("{count} unverified", count=counts["unverified"]),
                 t("{count} unchanged", count=counts["unchanged"])]
        self.summary.setText(" · ".join(parts) + (t("\n{count} access error(s).", count=len(result["errors"])) if result["errors"] else ""))
        self.summary.setToolTip("\n".join(result["errors"][:30]))
        self.tabs.setCurrentIndex(2)
        changed = counts["modified"] + counts["added"] + counts["missing"] + counts["metadata"]
        toast(self, t("Verification complete: {count} change(s).", count=changed),
              "warning" if changed else "ok")

    def _delete(self) -> None:
        baseline = self.baselines.current_data()
        if baseline is not None and confirm(self, t("Delete baseline"), t('Delete "{name}" permanently?', name=baseline["name"])):
            self.db.delete_baseline(baseline["id"])
            self._load_baselines()