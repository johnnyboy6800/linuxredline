"""Dashboard: live host overview, severity counts and real time-series charts."""

from __future__ import annotations

import time
from datetime import datetime

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import QGridLayout

from ...core.hostinfo import collect, prime_counters
from ...core.i18n import t
from ..notifications import NotificationsDialog
from .. import theme
from ..widgets import (
    SEVERITY_PILLS, Card, DataTable, LineChart, SeverityDonut, StatCard, button, format_bytes, label,
    local_time, now_text, row, severity_cells,
)
from .base import Page


class DashboardPage(Page):
    key = "dashboard"
    title = "Overview"
    subtitle = "Host state, alerts and trends collected in real time."
    scrollable = True
    open_requested = Signal(str)

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self._build_ui()
        prime_counters()
        self.timer = QTimer(self)  # keeps recording history while other pages are open
        self.timer.timeout.connect(self.refresh)
        self.timer.start(self._interval())

    def _interval(self) -> int:
        return max(2000, int(self.config.get("dashboard_refresh_ms", 5000)))

    def _build_ui(self) -> None:
        self.updated = label("", "small")
        self.add_action(self.updated)
        self.add_action(button(t("Notification history"), lambda: NotificationsDialog(self.db, self).exec()))
        self.add_action(button(t("Refresh"), self.refresh))

        stats = QGridLayout()
        stats.setSpacing(10)
        self.stats = {}
        for index, (key, caption, color) in enumerate((
            ("cpu", t("CPU"), theme.BLUE), ("memory", t("Memory"), theme.PURPLE),
            ("disk", t("Disk /"), theme.ORANGE),
            ("processes", t("Processes"), theme.GREEN), ("connections", t("Connections"), theme.GREEN),
            ("alerts", t("Alerts"), theme.ACCENT),
        )):
            self.stats[key] = StatCard(caption, color)
            stats.addWidget(self.stats[key], 0, index)
            stats.setColumnStretch(index, 1)
        self.content.addLayout(stats)

        host = Card(t("Host"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        self.facts = {}
        for index, (key, caption) in enumerate((
            ("hostname", t("Hostname")), ("distro", t("Distribution")), ("kernel", t("Kernel")),
            ("username", t("User")), ("uptime", t("Uptime")), ("investigation", t("Last investigation")),
        )):
            grid.addWidget(label(caption, "small"), 0, index)
            self.facts[key] = label("—", "mono", wrap=True, select=True)
            grid.addWidget(self.facts[key], 1, index)
            grid.setColumnStretch(index, 1)
        host.body.addLayout(grid)
        self.content.addWidget(host)

        charts = QGridLayout()
        charts.setSpacing(12)
        self.charts = {}
        for index, (key, title, hint, chart) in enumerate((
            ("cpu", t("CPU"), t("%"), LineChart(theme.BLUE, "%", ceiling=100)),
            ("memory", t("Memory"), t("%"), LineChart(theme.PURPLE, "%", ceiling=100)),
            ("network", t("Network traffic"), t("sent + received, KB/s"), LineChart(theme.GREEN, "KB/s")),
            ("alerts", t("Accumulated alerts"), t("total in database"), LineChart(theme.ACCENT)),
        )):
            card = Card(title, hint)
            card.body.addWidget(chart)
            self.charts[key] = chart
            charts.addWidget(card, index // 2, index % 2)
        self.content.addLayout(charts)

        severity = Card(t("Alerts by severity"))
        self.donut = SeverityDonut()
        severity.body.addWidget(self.donut)
        severity.body.addStretch(1)
        recent = Card(t("Recent alerts"))
        recent.body.addLayout(row(label(t("Double-click opens the investigation center."), "small"), stretch=True))
        self.recent = DataTable([t("Severity"), t("When"), t("Category"), t("Title")], [100, 140, 130], stretch=3,
                               empty=t("No alerts recorded. Scan processes, persistence or YARA to begin."),
                               pills={0: SEVERITY_PILLS})
        self.recent.setMinimumHeight(190)
        self.recent.doubleClicked.connect(lambda _i: self.open_requested.emit("investigation"))
        recent.body.addWidget(self.recent)
        recent.body.addWidget(label(t("Severity = verification priority, not a verdict."), "small"))
        self.content.addLayout(row(severity, (recent, 1), spacing=12))
        self.content.addStretch(1)

    def settings_changed(self) -> None:
        self.timer.start(self._interval())

    def activate(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        try:
            host = collect()
        except Exception as exc:
            self.updated.setText(t("Collection failed: {exc}", exc=str(exc)))
            return
        counts = self.db.alert_counts()
        total = sum(counts.values())
        root = next((d for d in host.disks if d.mount == "/"), host.disks[0] if host.disks else None)
        self.db.record_metric(host.hostname, host.cpu_percent, host.memory_percent, root.percent if root else 0,
                              host.net_bytes_sent, host.net_bytes_received, total)

        self.stats["cpu"].set(f"{host.cpu_percent:.0f}%", t("total usage"))
        self.stats["memory"].set(f"{host.memory_percent:.0f}%",
                                t("{used} of {total}", used=format_bytes(host.memory_used),
                                   total=format_bytes(host.memory_total)))
        self.stats["disk"].set(f"{root.percent:.0f}%" if root else "—",
                              t("{free} free", free=format_bytes(root.free)) if root else "")
        self.stats["processes"].set(host.process_count, t("visible"))
        self.stats["connections"].set(host.connection_count, t("inet sockets"))
        self.stats["alerts"].set(total, t("{count} critical or high",
                                         count=counts["critical"] + counts["high"]))
        self.facts["hostname"].setText(host.hostname)
        self.facts["distro"].setText(f"{host.distro} {host.distro_version}".strip())
        self.facts["kernel"].setText(host.kernel)
        self.facts["username"].setText(host.username)
        self.facts["uptime"].setText(host.uptime_human)
        cases = self.db.list_investigations()
        self.facts["investigation"].setText(cases[0]["name"] if cases else t("None"))
        self.donut.set_counts(counts)
        self.recent.set_rows([
            {"key": a["id"], "cells": [severity_cells(a["severity"])[0], local_time(a["last_seen"], "%d/%m %H:%M:%S"), t(a["category"]), a["title"]],
             "sort": [severity_cells(a["severity"])[1], a["last_seen"]]}
            for a in self.db.list_alerts(limit=8)
        ])
        self._draw_charts()
        self.updated.setText(t("Updated at {time}", time=now_text()))

    def _draw_charts(self) -> None:
        # Only the last hour: older rows belong to previous sessions.
        cutoff = time.time() - 3600
        samples = []
        for metric in reversed(self.db.list_metrics(limit=240)):
            stamp = local_time(metric["ts"], "%H:%M:%S")
            try:
                epoch = datetime.fromisoformat(metric["ts"]).timestamp()
            except ValueError:
                continue
            if epoch >= cutoff:
                samples.append((epoch, stamp, metric))
        labels = [stamp for _, stamp, _ in samples]
        self.charts["cpu"].set_data([m["cpu_percent"] or 0 for *_, m in samples], labels)
        self.charts["memory"].set_data([m["memory_percent"] or 0 for *_, m in samples], labels)
        self.charts["alerts"].set_data([m["alert_count"] or 0 for *_, m in samples], labels)
        rates, rate_labels = [], []
        for (t0, _, a), (t1, stamp, b) in zip(samples, samples[1:]):
            if 0 < t1 - t0 <= 180:  # gaps are not traffic
                moved = max(0, b["net_up"] - a["net_up"]) + max(0, b["net_down"] - a["net_down"])
                rates.append(moved / 1024 / (t1 - t0))
                rate_labels.append(stamp)
        self.charts["network"].set_data(rates, rate_labels)