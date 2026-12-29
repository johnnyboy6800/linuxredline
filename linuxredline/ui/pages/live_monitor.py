"""Real-time process, network and filesystem monitoring."""

from __future__ import annotations

import csv
import json
import time
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QComboBox, QFileDialog, QGridLayout, QLineEdit, QSpinBox

from ...core.i18n import t
from ...core.monitor import MonitorEngine
from ...core.notifications import NotificationService
from .. import theme
from ..widgets import (
    SEVERITY_PILLS, Card, DataTable, PathList, StatCard, Task, button, label, row, severity_cells, toast,
)
from .base import Page

MAX_EVENTS = 1000
TYPE_LABELS = {
    "process_start": "Process started", "process_exit": "Process exited", "network": "Network",
    "file_created": "File created", "file_modified": "File modified", "file_deleted": "File deleted",
    "suspicious": "Suspicious",
}
FILTERS = {
    "all": ("All events", None),
    "processes": ("Processes", {"process_start", "process_exit"}),
    "network": ("Network", {"network"}),
    "files": ("Files", {"file_created", "file_modified", "file_deleted"}),
    "suspicious": ("Suspicious", {"suspicious"}),
}


class LiveMonitorPage(Page):
    key = "monitor"
    title = "Live monitor"
    subtitle = "Processes, connections and directory changes. Keeps running while you use other screens."

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self.engine: MonitorEngine | None = None
        self.events: list = []
        self.running = False
        self._busy = False
        self._session = 0
        self._sequence = 0
        self._previous_net = None
        self._filter_keys = list(FILTERS)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self._build_ui()
        self._state("Stopped")

    def _build_ui(self) -> None:
        self.state = label("", "muted")
        self.add_action(self.state)
        self.start_button = button(t("Start"), self.start, "primary")
        self.pause_button = button(t("Pause"), self.pause)
        self.stop_button = button(t("Stop"), self.stop)
        for item in (self.start_button, self.pause_button, self.stop_button):
            self.add_action(item)

        stats = QGridLayout()
        stats.setSpacing(10)
        self.stats = {}
        for index, (key, caption, color) in enumerate((
            ("cpu", t("CPU"), theme.BLUE), ("memory", t("Memory"), theme.PURPLE),
            ("network", t("Network"), theme.GREEN),
            ("processes", t("Processes"), theme.GREEN),
            ("events", t("Events in session"), theme.BORDER_STRONG),
            ("suspicious", t("Suspicious events"), theme.ACCENT))):
            self.stats[key] = StatCard(caption, color)
            stats.addWidget(self.stats[key], 0, index)
            stats.setColumnStretch(index, 1)
        self.content.addLayout(stats)

        setup = Card(t("Watched directories"))
        self.directories = PathList(self.config.get("monitor_dirs", []), directories_only=True, height=62)
        self.directories.changed.connect(self._directories_changed)
        setup.body.addWidget(self.directories)
        self.interval = QSpinBox()
        self.interval.setRange(1, 60)
        self.interval.setSuffix(" s")
        self.interval.setValue(max(1, int(self.config.get("monitor_interval_ms", 2000)) // 1000))
        self.interval.valueChanged.connect(lambda v: self.timer.isActive() and self.timer.start(v * 1000))
        setup.body.addLayout(row(label(t("Interval"), "muted"), self.interval, stretch=True))
        self.content.addWidget(setup)

        self.search = QLineEdit()
        self.search.setPlaceholderText(t("Filter by process, PID or message…"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _t: self._render())
        self.filter = QComboBox()
        self.filter.addItems([t(label) for label, _ in FILTERS.values()])
        self.filter.currentIndexChanged.connect(lambda _i: self._render())
        self.content.addLayout(row((self.search, 1), self.filter, button(t("Export CSV"), self._export),
                                   button(t("Clear"), self._clear)))
        self.table = DataTable([t("Time"), t("Severity"), t("Type"), t("PID"), t("Process"), t("Message")],
                              [80, 100, 160, 70, 150], stretch=5, pills={1: SEVERITY_PILLS},
                              empty=t("No events. Start monitoring to observe the host."))
        self.content.addWidget(self.table, 1)

    def _state(self, text: str) -> None:
        self.state.setText(f"●  {t(text)}")
        color = {"Live": theme.GREEN, "Paused": theme.YELLOW, "Error": theme.ACCENT}.get(text, theme.MUTED)
        self.state.setStyleSheet(f"color: {color};")
        self.start_button.setText(t("Resume") if text == "Paused" else t("Start"))
        self.start_button.setEnabled(text != "Live")
        self.pause_button.setEnabled(text == "Live")
        self.stop_button.setEnabled(self.running)

    def start(self) -> None:
        if not self.running:
            self.running = True
            self._new_engine()
        self.timer.start(self.interval.value() * 1000)
        self._state("Live")

    def _new_engine(self) -> None:
        """Take a fresh reference snapshot off the GUI thread."""
        self._session += 1
        session = self._session
        engine = MonitorEngine(self.directories.paths())
        self.engine, self._busy, self._previous_net = None, True, None

        def prime():
            engine.reset()
            return engine

        def ready(result):
            if session == self._session:
                self.engine, self._busy = result, False

        Task.launch(prime, ready, lambda error: self._error(session, error))

    def pause(self) -> None:
        self.timer.stop()
        self._state("Paused")

    def stop(self) -> None:
        self.timer.stop()
        self.running = False
        self._session += 1  # discard in-flight results
        self.engine, self._busy = None, False
        self._state("Stopped")

    def session_state(self) -> tuple[list, int, bool, bool]:
        return list(self.events), self._sequence, self.running, self.timer.isActive()

    def restore_session(self, state: tuple[list, int, bool, bool]) -> None:
        events, sequence, running, live = state
        self.events, self._sequence = events, sequence
        self._render()
        if running:
            self.start()
            if not live:
                self.pause()

    def shutdown(self) -> None:
        self.stop()

    def _directories_changed(self) -> None:
        if self.running:
            self._new_engine()

    def settings_changed(self) -> None:
        self.directories.set_paths(self.config.get("monitor_dirs", []))
        self.interval.setValue(max(1, int(self.config.get("monitor_interval_ms", 2000)) // 1000))
        self._directories_changed()

    def _tick(self) -> None:
        if self._busy or self.engine is None:
            return
        self._busy = True
        session, engine = self._session, self.engine
        Task.launch(engine.tick, lambda result: self._ticked(session, result),
                    lambda error: self._error(session, error))

    def _error(self, session: int, error) -> None:
        if session != self._session:
            return
        self.stop()
        self._state("Error")
        toast(self, t("Monitoring interrupted: {error}", error=error), "error")

    def _ticked(self, session: int, result) -> None:
        if session != self._session:
            return
        self._busy = False
        events, sample = result
        new_alerts = False
        for event in events:
            self.db.add_monitor_event(event.event_type, event.severity, event.message, pid=event.pid,
                                      process_name=event.process_name, data=event.data)
            if event.event_type == "suspicious":
                self.db.record_alert(
                    "monitor", event.severity, event.message[:180],
                    event.data.get("reason", t("Heuristic monitoring clue.")), "monitor",
                    location=event.data.get("exe", ""), process_pid=event.pid,
                    dedupe_key=f"monitor:{event.data.get('exe') or event.pid}:{event.data.get('category', '')}",
                    data={"recommendation": event.data.get("recommendation", "")})
                new_alerts = True
                category = "network" if event.data.get("category") == "Network" else "process"
                sent = NotificationService(self.db, self.config).notify(
                    category, event.message[:180], str(event.data.get("reason", "")), event.severity,
                    dedupe_key=f"monitor:{event.data.get('exe') or event.pid}:{event.data.get('category', '')}")
                if sent and not sent["deduplicated"]:
                    toast(self, event.message[:180], "warning")
            self._sequence += 1
            self.events.append((self._sequence, event))
        del self.events[:-MAX_EVENTS]
        if new_alerts:
            self.data_changed.emit()
        if events:
            self._render()
        self.stats["cpu"].set(f"{sample.cpu_percent:.0f}%")
        self.stats["memory"].set(f"{sample.memory_percent:.0f}%")
        self.stats["processes"].set(sample.process_count)
        if self._previous_net and sample.timestamp > self._previous_net[2]:
            elapsed = sample.timestamp - self._previous_net[2]
            up = max(0, sample.net_up - self._previous_net[0]) / 1024 / elapsed
            down = max(0, sample.net_down - self._previous_net[1]) / 1024 / elapsed
            self.stats["network"].set(f"{up + down:.0f} KB/s", f"↑ {up:.0f}   ↓ {down:.0f}")
        self._previous_net = (sample.net_up, sample.net_down, sample.timestamp)

    def _visible_events(self) -> list:
        allowed = FILTERS[self._filter_keys[self.filter.currentIndex()]][1]
        needle = self.search.text().strip().casefold()
        return [(n, e) for n, e in reversed(self.events)
                if (allowed is None or e.event_type in allowed)
                and (not needle or needle in f"{e.pid} {e.process_name} {e.message}".casefold())]

    def _render(self) -> None:
        rows = []
        for number, event in self._visible_events():
            text, rank = severity_cells(event.severity)
            rows.append({"key": number, "data": event,
                         "cells": [time.strftime("%H:%M:%S", time.localtime(event.timestamp)), text,
                                   t(TYPE_LABELS.get(event.event_type, event.event_type)), event.pid or "",
                                   event.process_name, event.message],
                         "sort": [number, rank, None, event.pid or -1],
                         "tip": event.data.get("reason") or event.data.get("cmdline") or event.data.get("path") or event.message})
        self.table.set_rows(rows)
        self.stats["events"].set(len(self.events))
        self.stats["suspicious"].set(sum(1 for _, e in self.events if e.event_type == "suspicious"))

    def _clear(self) -> None:
        self.events.clear()
        self._render()

    def _export(self) -> None:
        visible = self._visible_events()
        if not visible:
            toast(self, t("No events to export."), "warning")
            return
        default = Path(self.config.get("evidence_dir", ".")) / "monitor_events.csv"
        path, _ = QFileDialog.getSaveFileName(self, t("Export events"), str(default), "CSV (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(["timestamp", "event_type", "severity", "pid", "process_name", "message", "data_json"])
                for _, e in reversed(visible):
                    writer.writerow([time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(e.timestamp)), e.event_type,
                                     e.severity, e.pid or "", e.process_name, e.message,
                                     json.dumps(e.data, ensure_ascii=False, default=str)])
        except OSError as exc:
            toast(self, t("Export failed: {exc}", exc=str(exc)), "error")
            return
        toast(self, t("Events exported to {path}", path=path))