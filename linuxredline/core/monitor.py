"""Lightweight change monitoring engine (no Qt dependency).

The engine compares process, network and directory snapshots between ticks and
returns events.  It emits investigation leads for new executables from
temporary locations or with elevated bits, never a malware verdict.
"""

from __future__ import annotations

from .i18n import t

import os
import time
from dataclasses import dataclass, field
from typing import Iterable

import psutil

from .network import collect_connections
from .processes import (
    ProcessCollector,
    ProcessInfo,
    assess_process,
)
from .models import ConnectionInfo


@dataclass
class MonitorSample:
    timestamp: float
    cpu_percent: float
    memory_percent: float
    net_up: int
    net_down: int
    process_count: int


@dataclass
class MonitorEvent:
    timestamp: float
    event_type: str
    severity: str
    message: str
    pid: int | None = None
    process_name: str = ""
    data: dict = field(default_factory=dict)


class MonitorEngine:
    def __init__(
        self,
        directories: Iterable[str] | None = None,
        max_files_per_dir: int = 2000,
    ) -> None:
        self.directories = [str(path) for path in (directories or ["/tmp", "/var/tmp"])]
        self.max_files_per_dir = max_files_per_dir
        self._collector = ProcessCollector()
        self._previous_pids: dict[int, ProcessInfo] = {}
        self._previous_connections: set[tuple] = set()
        self._previous_signatures: dict[str, dict[str, tuple[int, int]]] = {}
        self._last_alert: dict[tuple[int, str], float] = {}
        self._truncated: set[str] = set()

    def reset(self) -> None:
        self._previous_pids = {process.pid: process for process in self._collector.collect()}
        self._previous_connections = self._connection_signature_set(self._safe_connections())
        self._previous_signatures = {}
        self._last_alert.clear()
        self._signature_directories(force=True)

    def _safe_connections(self) -> list[ConnectionInfo]:
        try:
            return collect_connections()
        except RuntimeError:
            return []

    @staticmethod
    def _connection_signature_set(connections: Iterable[ConnectionInfo]) -> set[tuple]:
        return {
            (
                connection.pid or -1,
                connection.protocol,
                connection.local_address,
                connection.remote_address,
                connection.status,
            )
            for connection in connections
        }

    def _signature_directories(self, force: bool = False) -> dict[str, dict[str, tuple[int, int]]]:
        result: dict[str, dict[str, tuple[int, int]]] = {}
        for directory in self.directories:
            if not os.path.isdir(directory):
                continue
            signature: dict[str, tuple[int, int]] = {}
            count = 0
            for dirpath, dirnames, filenames in os.walk(directory):
                dirnames[:] = [
                    name
                    for name in sorted(dirnames)
                    if not os.path.islink(os.path.join(dirpath, name))
                ]
                for name in sorted(filenames):
                    if count >= self.max_files_per_dir:
                        break
                    path = os.path.join(dirpath, name)
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    signature[path] = (st.st_mtime_ns, st.st_size)
                    count += 1
                if count >= self.max_files_per_dir:
                    break
            if count >= self.max_files_per_dir:
                self._truncated.add(directory)
            else:
                self._truncated.discard(directory)
            result[directory] = signature
            if force:
                self._previous_signatures[directory] = signature
        return result

    def _directory_events(self) -> list[MonitorEvent]:
        events: list[MonitorEvent] = []
        current = self._signature_directories()
        for directory, signature in current.items():
            previous = self._previous_signatures.get(directory)
            if previous is None:  # first sight of this directory: just learn it
                continue
            for path in sorted(set(signature) - set(previous)):
                events.append(
                    MonitorEvent(
                        timestamp=time.time(),
                        event_type="file_created",
                        severity="info",
                        message=t("New file in {directory}: {name}", directory=directory, name=os.path.basename(path)),
                        data={"path": path, "directory": directory},
                    )
                )
            # A truncated listing cannot prove that a file was removed.
            removed = set() if directory in self._truncated else set(previous) - set(signature)
            for path in sorted(removed):
                events.append(
                    MonitorEvent(
                        timestamp=time.time(),
                        event_type="file_deleted",
                        severity="info",
                        message=t("File removed from {directory}: {name}", directory=directory, name=os.path.basename(path)),
                        data={"path": path, "directory": directory},
                    )
                )
            for path in sorted(set(signature) & set(previous)):
                if signature[path] != previous[path]:
                    events.append(
                        MonitorEvent(
                            timestamp=time.time(),
                            event_type="file_modified",
                            severity="info",
                            message=t("File modified in {directory}: {name}", directory=directory, name=os.path.basename(path)),
                            data={"path": path, "directory": directory},
                        )
                    )
        self._previous_signatures = current
        return events[:200]

    def _network_events(self, connections: list[ConnectionInfo]) -> list[MonitorEvent]:
        current = self._connection_signature_set(connections)
        events: list[MonitorEvent] = []
        for signature in sorted(current - self._previous_connections):
            pid, protocol, local, remote, status = signature
            connection = next(
                (
                    item
                    for item in connections
                    if (item.pid or -1, item.protocol, item.local_address, item.remote_address, item.status)
                    == signature
                ),
                None,
            )
            if connection is None:
                continue
            if connection.is_external or connection.status == "LISTEN":
                events.append(
                    MonitorEvent(
                        timestamp=time.time(),
                        event_type="network",
                        severity="info",
                        message=f"{connection.protocol} {connection.local_address} -> "
                        f"{connection.remote_address or '*:0'} ({connection.status})"
                        + (f" pid={connection.pid}" if connection.pid else ""),
                        pid=connection.pid,
                        process_name=connection.process_name,
                        data={
                            "family": connection.family,
                            "local": connection.local_address,
                            "remote": connection.remote_address,
                            "status": connection.status,
                        },
                    )
                )
        self._previous_connections = current
        return events[:200]

    def tick(self) -> tuple[list[MonitorEvent], MonitorSample]:
        now = time.time()
        processes = self._collector.collect()
        current_pids = {process.pid: process for process in processes}
        new_processes = [
            process for pid, process in current_pids.items() if pid not in self._previous_pids
        ]
        exited = [
            process for pid, process in self._previous_pids.items() if pid not in current_pids
        ]
        events: list[MonitorEvent] = []

        try:
            connections = collect_connections()
        except RuntimeError:
            connections = []

        for process in new_processes:
            findings = assess_process(process, current_pids, connections)
            events.append(
                MonitorEvent(
                    timestamp=now,
                    event_type="process_start",
                    severity="info",
                    message=t("Process started: {name} (pid {pid})", name=process.name, pid=process.pid),
                    pid=process.pid,
                    process_name=process.name,
                    data={"exe": process.exe, "cmdline": process.cmdline[:500]},
                )
            )
            for finding in findings:
                if finding.severity not in {"high", "medium"}:
                    continue
                throttle_key = (process.pid, finding.category)
                if now - self._last_alert.get(throttle_key, 0) < 600:
                    continue
                self._last_alert[throttle_key] = now
                events.append(
                    MonitorEvent(
                        timestamp=now,
                        event_type="suspicious",
                        severity=finding.severity,
                        message=f"{finding.title}: {finding.process.name} (pid {process.pid})",
                        pid=process.pid,
                        process_name=process.name,
                        data={
                            "category": finding.category,
                            "reason": finding.reason,
                            "recommendation": finding.recommendation,
                            "exe": process.exe,
                        },
                    )
                )

        for process in exited:
            events.append(
                MonitorEvent(
                    timestamp=now,
                    event_type="process_exit",
                    severity="info",
                    message=t("Process exited: {name} (pid {pid})", name=process.name, pid=process.pid),
                    pid=process.pid,
                    process_name=process.name,
                )
            )

        events.extend(self._network_events(connections))
        events.extend(self._directory_events())

        mem = psutil.virtual_memory()
        net = psutil.net_io_counters()
        sample = MonitorSample(
            timestamp=now,
            cpu_percent=psutil.cpu_percent(interval=None),
            memory_percent=mem.percent,
            net_up=net.bytes_sent,
            net_down=net.bytes_recv,
            process_count=len(processes),
        )
        self._previous_pids = current_pids
        return events, sample

    def watch_directories(self, directories: Iterable[str]) -> None:
        self.directories = [str(path) for path in directories]
        self._signature_directories(force=True)