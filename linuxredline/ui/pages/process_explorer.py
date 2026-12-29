"""Process explorer with per-process forensics and heuristic leads."""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QCheckBox, QLineEdit, QSplitter

from ...core.network import collect_connections
from ...core.processes import SEVERITY_ORDER, ProcessCollector, assess_process, load_process_details
from ...core.i18n import t
from ..widgets import (
    SEVERITY_PILLS, DataTable, DetailPanel, Task, button, copy_text, format_bytes, label, now_text, row,
    severity_cells, toast,
)
from .base import Page


class ProcessExplorerPage(Page):
    key = "processes"
    title = "Processes"
    subtitle = "Inventory, forensic details, SHA-256 hash and heuristic clues."

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self.collector = ProcessCollector()
        self.processes: dict = {}
        self.findings: dict = {}
        self._busy = False
        self._visible = False
        self._wanted: int | None = None
        self._build_ui()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

    def _build_ui(self) -> None:
        self.status = label("", "small")
        self.auto = QCheckBox(t("Auto-refresh"))
        self.auto.setChecked(True)
        self.auto.toggled.connect(lambda _on: self._schedule())
        self.add_action(self.status)
        self.add_action(self.auto)
        self.add_action(button(t("Refresh"), self.refresh))

        self.search = QLineEdit()
        self.search.setPlaceholderText(t("Filter by PID, name, user, executable or arguments…"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _t: self._fill())
        self.leads_only = QCheckBox(t("Show only leads"))
        self.leads_only.toggled.connect(lambda _on: self._fill())
        self.content.addLayout(row((self.search, 1), self.leads_only, button(t("Export CSV"), lambda: self.table.export_csv())))

        splitter = QSplitter()
        self.table = DataTable(
            [t("Risk"), t("PID"), t("Name"), t("User"), t("CPU %"), t("Mem %"), t("PPID"), t("Status"),
             t("Started"), t("Executable")],
            [80, 70, 170, 100, 70, 70, 70, 90, 150, 320], pills={0: SEVERITY_PILLS},
            sort=(0, Qt.SortOrder.DescendingOrder), empty=t("No process matches the filter."))
        self.table.selected.connect(self._on_selected)
        self.panel = DetailPanel(t("Select a process to see hash, hierarchy, connections, open files and clues."))
        splitter.addWidget(self.table)
        splitter.addWidget(self.panel)
        splitter.setSizes([760, 420])
        splitter.setChildrenCollapsible(False)
        self.content.addWidget(splitter, 1)

    def activate(self) -> None:
        self._visible = True
        self.refresh()
        self._schedule()

    def deactivate(self) -> None:
        self._visible = False
        self.timer.stop()

    def settings_changed(self) -> None:
        self._schedule()

    def _schedule(self) -> None:
        if self._visible and self.auto.isChecked():
            self.timer.start(max(1000, int(self.config.get("process_refresh_ms", 2000))))
        else:
            self.timer.stop()

    def refresh(self) -> None:
        if self._busy:
            return
        self._busy = True
        Task.launch(self._collect, self._collected, self._failed)

    def _collect(self):
        processes = {p.pid: p for p in self.collector.collect()}
        try:
            connections = collect_connections()
        except RuntimeError:
            connections = []
        return processes, {pid: assess_process(p, processes, connections) for pid, p in processes.items()}

    def _failed(self, error) -> None:
        self._busy = False
        self.status.setText(t("Failed to collect processes: {error}", error=str(error)))

    def _collected(self, result) -> None:
        self._busy = False
        self.processes, self.findings = result
        self._fill()

    def _fill(self) -> None:
        needle = self.search.text().strip().casefold()
        rows = []
        for pid, p in self.processes.items():
            findings = self.findings.get(pid, [])
            if self.leads_only.isChecked() and not findings:
                continue
            if needle and needle not in f"{pid} {p.name} {p.username} {p.exe} {p.cmdline}".casefold():
                continue
            worst = min(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9), default=None)
            text, rank = severity_cells(worst.severity) if worst else ("", -1)
            rows.append({
                "key": pid, "data": pid,
                "cells": [text, pid, p.name, p.username, f"{p.cpu_percent:.1f}", f"{p.memory_percent:.1f}",
                          p.ppid, t(p.status), p.created_text, p.exe or "-"],
                "sort": [rank * 100 + len(findings), pid, None, None, p.cpu_percent, p.memory_percent, p.ppid,
                         None, p.create_time],
                "tip": "\n".join(f"{f.title}" for f in findings),
            })
        self.table.set_rows(rows)
        leads = sum(1 for f in self.findings.values() if f)
        self.status.setText(t("{shown} of {total} · {leads} with leads · {time}",
                             shown=len(rows), total=len(self.processes), leads=leads, time=now_text()))

    def _on_selected(self, pid) -> None:
        self._wanted = pid
        if pid is None:
            self.panel.clear()
            return
        self.panel.clear(t("Loading details and calculating SHA-256…"))
        Task.launch(lambda: load_process_details(pid), lambda payload: self._show(pid, payload),
                    lambda error: self._show(pid, {"error": str(error)}))

    def _show(self, pid: int, payload: dict) -> None:
        if pid != self._wanted:  # a newer selection owns the panel
            return
        if payload.get("error"):
            self.panel.clear(payload["error"])
            return
        info, parent = payload["info"], payload["parent"]
        panel = self.panel
        sha = payload.get("sha256")
        panel.start(f"{info.name}  ·  PID {pid}", info.exe or t("Executable not accessible"))
        actions = [button(t("Copy SHA-256"), lambda: copy_text(self, sha)) if sha else None,
                   button(t("Copy command"), lambda: copy_text(self, info.cmdline)) if info.cmdline else None,
                   button(t("Reload"), lambda: self._on_selected(pid))]
        panel.add(row(*[a for a in actions if a], stretch=True))

        findings = self.findings.get(pid, [])
        panel.section(t("Heuristic clues ({count})", count=len(findings)))
        if not findings:
            panel.text(t("No indication for this process right now."), "muted")
        for finding in findings:
            panel.severity(finding.severity)
            panel.text(finding.title, "sectionTitle")
            panel.text(finding.reason)
            panel.text(finding.recommendation, "muted")
            panel.add(row(button(t("Register alert"), lambda f=finding: self._register(f), "primary"), stretch=True))
        if findings:
            panel.text(t("Clues guide the investigation; they are not a malware verdict."), "small")

        panel.section(t("Identity"))
        panel.pairs([
            (t("Command line"), info.cmdline or "-"), (t("SHA-256"), sha or t("Unavailable")),
            (t("User"), f"{info.username or '-'}  (uid {info.uid}, gid {info.gid})"),
            (t("Parent"), f"{parent.pid} · {parent.name}" if parent else str(info.ppid)),
            (t("Status"), t(info.status)), (t("Started"), info.created_text), (t("Threads"), info.num_threads),
            (t("CPU / Memory"), f"{info.cpu_percent:.1f}% / {info.memory_percent:.1f}% ({format_bytes(info.memory_rss)})"),
            (t("Mode"), oct(info.mode & 0o7777) if info.mode else "-"),
            (t("setuid / setgid"), f"{t('Yes') if info.is_setuid else t('No')} / {t('Yes') if info.is_setgid else t('No')}"),
        ])
        children = payload["children"]
        panel.section(t("Child processes ({count})", count=len(children)))
        for child in children[:30]:
            panel.add(row(button(f"{child.pid} · {child.name}", lambda c=child.pid: self._jump(c)), stretch=True))
        if not children:
            panel.text(t("No direct children."), "muted")
        connections = payload["connections"]
        panel.section(t("Connections ({count})", count=len(connections)))
        if connections:
            panel.code("\n".join(f"{c.protocol}  {c.local_address} → {c.remote_address if c.remote_port else '-'}  {c.status}"
                                 for c in connections), 110)
        else:
            panel.text(t("No connections returned or access denied."), "muted")
        files = payload["open_files"]
        panel.section(t("Open files ({count})", count=len(files)))
        if files:
            panel.code("\n".join(files[:500]), 130)
        else:
            panel.text(t("No accessible files."), "muted")

    def _jump(self, pid: int) -> None:
        self.search.clear()
        self.leads_only.setChecked(False)
        self.table.select_key(pid)

    def _register(self, finding) -> None:
        process = finding.process
        try:
            alert_id = self.db.record_alert(
                category="process-heuristic", severity=finding.severity,
                title=f"{process.name} (pid {process.pid}) — {finding.title}",
                description=f"{finding.reason}\n\n{t('Recommendation:')} {finding.recommendation}",
                source="process-heuristic", location=process.exe, process_pid=process.pid,
                dedupe_key=f"proc:{process.exe or process.pid}:{finding.category}",
                data={"ppid": process.ppid, "username": process.username, "lead_only": True})
        except Exception as exc:
            toast(self, t("Failed to register alert: {error}", error=str(exc)), "error")
            return
        self.data_changed.emit()
        toast(self, t("Alert #{id} registered. Assign it in Investigations.", id=alert_id))