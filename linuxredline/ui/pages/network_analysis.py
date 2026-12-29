"""Network connection investigation and optional IP threat intelligence."""

from __future__ import annotations

import psutil
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QCheckBox, QComboBox, QGridLayout, QLineEdit, QSplitter
from shiboken6 import isValid

from ...core.i18n import t
from ...core.network import (
    collect_connections,
    collect_connections_privileged,
    external_connections,
    listening_connections,
    local_ips,
)
from ...core.processes import hash_file
from ...core.threatintel import lookup_ip
from .. import theme
from ..widgets import (
    DataTable, DetailPanel, StatCard, Task, button, confirm, copy_text, label, now_text, row, toast,
)
from .base import Page

SERVICES = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB"}
FILTERS = {
    "all": ("All", lambda c: True),
    "external": ("External", lambda c: c.is_external),
    "listening": ("Listening", lambda c: c.status == "LISTEN"),
    "loopback": ("Loopback", lambda c: c.is_loopback),
    "tcp": ("TCP", lambda c: c.protocol == "TCP"),
    "udp": ("UDP", lambda c: c.protocol == "UDP"),
}


class NetworkAnalysisPage(Page):
    key = "network"
    title = "Network"
    subtitle = "Active connections, associated processes and optional threat intelligence."

    def __init__(self, database, config) -> None:
        super().__init__(database, config)
        self.connections: list = []
        self._busy = False
        self._visible = False
        self._intel_results: dict[str, str] = {}
        self._intel_label = None
        self._intel_ip = ""
        self._filter_keys = list(FILTERS)
        self._build_ui()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

    def _build_ui(self) -> None:
        self.status = label("", "small")
        self.auto = QCheckBox(t("Auto-refresh"))
        self.auto.setChecked(True)
        self.add_action(self.status)
        self.privileged = QCheckBox(t("Privileged scan"))
        self.privileged.setChecked(False)
        self.privileged.setToolTip(
            t("Uses 'ss' via pkexec to see sockets of all users; may ask for your password. "
              "Uncheck to use /proc only, without privileges.")
        )
        self.add_action(self.auto)
        self.add_action(self.privileged)
        self.add_action(button(t("Refresh"), self.refresh))

        stats = QGridLayout()
        stats.setSpacing(10)
        self.stats = {}
        for index, (key, caption, color) in enumerate((
            ("total", t("Connections"), theme.BLUE), ("external", t("External"), theme.ORANGE),
            ("listening", t("Listening"), theme.PURPLE), ("interfaces", t("Local addresses"), theme.GREEN))):
            self.stats[key] = StatCard(caption, color)
            stats.addWidget(self.stats[key], 0, index)
            stats.setColumnStretch(index, 1)
        self.content.addLayout(stats)

        self.search = QLineEdit()
        self.search.setPlaceholderText(t("Filter by process, PID, address or port…"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _t: self._fill())
        self.filter = QComboBox()
        self.filter.addItems([t(label) for label, _ in FILTERS.values()])
        self.filter.currentIndexChanged.connect(lambda _i: self._fill())
        self.content.addLayout(row((self.search, 1), self.filter, button(t("Export CSV"), lambda: self.table.export_csv())))

        splitter = QSplitter()
        self.table = DataTable([t("PID"), t("Process"), t("Protocol"), t("Local"), t("Remote"), t("State"), t("Destination")],
                              [70, 140, 80, 190, 190, 110, 80],
                              empty=t("No connections match the filter."),
                              pills={6: {t("external"): theme.ORANGE}})
        self.table.selected.connect(self._show)
        self.panel = DetailPanel(t("Select a connection to inspect the process and look up the IP."))
        splitter.addWidget(self.table)
        splitter.addWidget(self.panel)
        splitter.setSizes([780, 400])
        splitter.setChildrenCollapsible(False)
        self.content.addWidget(splitter, 1)

    def activate(self) -> None:
        self._visible = True
        self.refresh()
        self.timer.start(5000)

    def deactivate(self) -> None:
        self._visible = False
        self.timer.stop()

    def settings_changed(self) -> None:
        connection = self.table.current_data()
        if connection is not None:
            self._show(connection)

    def refresh(self) -> None:
        if self._busy or (self.sender() is self.timer and not self.auto.isChecked()):
            return
        self._busy = True

        if self.privileged.isChecked():
            Task.launch(lambda: (collect_connections_privileged(), local_ips()), self._collected, self._failed)
        else:
            Task.launch(lambda: (collect_connections(), local_ips()), self._collected, self._failed)

    def _failed(self, error) -> None:
        self._busy = False
        self.status.setText(str(error))

    def _collected(self, result) -> None:
        self._busy = False
        self.connections, addresses = result
        self.stats["total"].set(len(self.connections), t("inet sockets"))
        self.stats["external"].set(len(external_connections(self.connections)), t("public destination"))
        self.stats["listening"].set(len(listening_connections(self.connections)), t("open ports"))
        public = [a for a in addresses if not a["loopback"]]
        self.stats["interfaces"].set(len(public), str(public[0]["address"]) if public else t("loopback only"))
        self.stats["interfaces"].setToolTip("\n".join(f"{a['interface']}: {a['address']}" for a in addresses))
        self.status.setText(t("Updated at {time}", time=now_text()))
        self._fill()

    def _fill(self) -> None:
        mode = self._filter_keys[self.filter.currentIndex()]
        predicate = FILTERS[mode][1]
        needle = self.search.text().strip().casefold()
        rows = []
        for c in self.connections:
            remote = c.remote_address if c.remote_port else "-"
            if not predicate(c) or (needle and needle not in f"{c.pid} {c.process_name} {c.local_address} {remote} {c.status}".casefold()):
                continue
            rows.append({"key": c.key, "data": c,
                         "cells": [c.pid or "-", c.process_name or "-", c.protocol, c.local_address, remote,
                                   c.status, t("external") if c.is_external else ""],
                         "sort": [c.pid or -1]})
        self.table.set_rows(rows)

    def _show(self, c) -> None:
        self._intel_label = None
        if c is None:
            self.panel.clear()
            return
        panel = self.panel
        panel.start(c.remote_address if c.remote_port else c.local_address, f"{c.protocol} · {c.family} · {c.status}")
        panel.pairs([(t("Local"), c.local_address), (t("Remote"), c.remote_address if c.remote_port else "-"),
                     (t("PID"), c.pid or "-"), (t("External"), t("Yes") if c.is_external else t("No"))])

        panel.section(t("Process"))
        if c.pid is None:
            panel.text(t("PID unavailable (mapping all sockets may require privileges)."), "muted")
        else:
            try:
                process = psutil.Process(c.pid)
                values = [(t("Name"), process.name())]
                for caption, getter in ((t("User"), process.username), (t("Executable"), process.exe),
                                        (t("Command"), lambda: " ".join(process.cmdline()))):
                    try:
                        values.append((caption, getter() or "-"))
                    except psutil.AccessDenied:
                        values.append((caption, t("Access denied")))
                panel.pairs(values)
                exe = dict(values).get(t("Executable"), "")
                if exe.startswith("/"):
                    panel.text(t("SHA-256 of the executable"), "muted")
                    digest = panel.text(t("Calculating…"), "mono")
                    key = c.key
                    Task.launch(lambda: hash_file(f"/proc/{c.pid}/exe", use_cache=False),
                                lambda value: self._set_hash(key, digest, value),
                                lambda error: self._set_hash(key, digest, t("Unavailable")))
            except psutil.Error:
                panel.text(t("Process exited or inaccessible."), "muted")

        panel.section(t("Threat intelligence"))
        if not (c.is_external and c.remote_port):
            panel.text(t("Only external destinations can be queried."), "muted")
            panel.add(row(button(t("Copy address"), lambda: copy_text(self, c.local_address)), stretch=True))
            return
        ip = c.remote_ip
        buttons = []
        for service, name in SERVICES.items():
            item = button(name, lambda s=service: self._request(s, ip))
            ready = bool(self.config.get("allow_external_lookup") and self.config.get(f"{service}_api_key"))
            item.setEnabled(ready)
            item.setToolTip("" if ready else t("Add the key and allow lookups in Settings."))
            buttons.append(item)
        panel.add(row(*buttons, button(t("Copy IP"), lambda: copy_text(self, ip)), stretch=True))
        self._intel_ip = ip
        self._intel_label = panel.text(self._intel_results.get(ip, t("Only the IP is sent, after your confirmation.")), "muted")

    def _set_hash(self, key, widget, value: str) -> None:
        if self.table.current_key() == key and isValid(widget):
            widget.set_value(value)

    def _request(self, service: str, ip: str) -> None:
        name = SERVICES[service]
        if not confirm(self, t("Authorize external lookup"),
                       t("Send only the IP {ip} to {name}?\n\nNo system or evidence data will be sent.", ip=ip, name=name)):
            return
        self._set_intel(ip, t("Querying {name}…", name=name), silent=True)
        Task.launch(lambda: lookup_ip(ip, service, self.config.get("virustotal_api_key", ""),
                                      self.config.get("abuseipdb_api_key", "")),
                    lambda data: self._intel_done(ip, data),
                    lambda error: self._set_intel(ip, t("Query failed: {error}", error=error)))

    def _intel_done(self, ip: str, d: dict) -> None:
        if d["source"] == "VirusTotal":
            text = (t("VirusTotal: {malicious} malicious, {suspicious} suspicious, {clean} clean, "
                      "{undetected} undetected\nCountry {country} · ASN {asn} · {owner}",
                      malicious=d['malicious'], suspicious=d['suspicious'], clean=d['clean'],
                      undetected=d['undetected'], country=d['country'] or '-', asn=d['asn'] or '-',
                      owner=d['owner'] or '-'))
        else:
            text = (t("AbuseIPDB: abuse score {score}/100, {reports} reports\n"
                      "Country {country} · ISP {isp} · Domain {domain}",
                      score=d['score'], reports=d['reports'], country=d['country'] or '-',
                      isp=d['isp'] or '-', domain=d['domain'] or '-'))
        self._set_intel(ip, text)

    def _set_intel(self, ip: str, text: str, silent: bool = False) -> None:
        self._intel_results[ip] = text
        if self._intel_label is not None and self._intel_ip == ip:
            self._intel_label.setText(text)
        elif not silent:
            toast(self, t("{ip}: {msg}", ip=ip, msg=text))