"""Plain data structures shared by collectors, UI and reports."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class DiskUsage:
    device: str
    mount: str
    total: int
    used: int
    free: int
    percent: float


@dataclass
class HostInfo:
    hostname: str
    distro: str
    distro_version: str
    kernel: str
    username: str
    uptime_seconds: float
    cpu_percent: float
    memory_total: int
    memory_available: int
    memory_percent: float
    disks: list[DiskUsage] = field(default_factory=list)
    process_count: int = 0
    connection_count: int = 0
    net_bytes_sent: int = 0
    net_bytes_received: int = 0
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def uptime_human(self) -> str:
        seconds = int(max(0, self.uptime_seconds))
        days, rem = divmod(seconds, 86400)
        hours, rem = divmod(rem, 3600)
        minutes, seconds = divmod(rem, 60)
        parts = []
        if days:
            parts.append(f"{days}d")
        if days or hours:
            parts.append(f"{hours}h")
        parts.append(f"{minutes}m")
        return " ".join(parts)

    @property
    def memory_used(self) -> int:
        return max(0, self.memory_total - self.memory_available)


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    name: str
    exe: str
    cmdline: str
    username: str
    cpu_percent: float
    memory_rss: int
    memory_percent: float
    status: str
    create_time: float
    num_threads: int
    uid: int
    gid: int
    mode: int = 0
    is_setuid: bool = False
    is_setgid: bool = False

    @property
    def created_text(self) -> str:
        return _iso(self.create_time)

    @property
    def created_utc(self) -> str:
        return datetime.fromtimestamp(self.create_time, tz=timezone.utc).isoformat(timespec="seconds")

    @property
    def exe_dir(self) -> str:
        return os.path.dirname(self.exe)

    @property
    def memory_rss_mb(self) -> float:
        return self.memory_rss / (1024 * 1024)


@dataclass
class ProcessFinding:
    severity: str
    category: str
    title: str
    reason: str
    recommendation: str
    process: ProcessInfo

    @property
    def lead_only(self) -> bool:
        """Heuristics produce investigation leads, never a malware verdict."""
        return True


@dataclass
class ConnectionInfo:
    family: str
    protocol: str
    local_address: str
    remote_address: str
    status: str
    pid: int | None
    process_name: str
    uid: int | None = None

    @property
    def local_ip(self) -> str:
        return self.local_address.rsplit(":", 1)[0] if ":" in self.local_address else self.local_address

    @property
    def local_port(self) -> int:
        try:
            return int(self.local_address.rsplit(":", 1)[1])
        except (ValueError, IndexError):
            return 0

    @property
    def remote_ip(self) -> str:
        return self.remote_address.rsplit(":", 1)[0] if ":" in self.remote_address else self.remote_address

    @property
    def remote_port(self) -> int:
        try:
            return int(self.remote_address.rsplit(":", 1)[1])
        except (ValueError, IndexError):
            return 0

    @property
    def is_loopback(self) -> bool:
        return self.local_ip in {"127.0.0.1", "::1", "0:0:0:0:0:0:0:1"} or self.local_ip.startswith("127.")

    @property
    def is_external(self) -> bool:
        import ipaddress

        if not self.remote_port:
            return False
        try:
            ip = ipaddress.ip_address(self.remote_ip)
        except ValueError:
            return False
        return ip.is_global

    @property
    def endpoint(self) -> str:
        return f"{self.remote_ip}:{self.remote_port}" if self.remote_port else "-"

    @property
    def key(self) -> str:
        """Stable identity used to keep a selection across refreshes."""
        return f"{self.pid}|{self.protocol}|{self.local_address}|{self.remote_address}"


@dataclass
class PersistenceFinding:
    severity: str
    kind: str
    name: str
    location: str
    owner: str
    group: str
    mode: int
    mtime: str
    details: str
    indicators: list[str] = field(default_factory=list)
    enabled: bool | None = None
    line_number: int | None = None

    @property
    def mode_octal(self) -> str:
        return oct(self.mode & 0o7777)[2:].zfill(4)


@dataclass
class IntegrityRecord:
    path: str
    sha256: str
    size: int
    mtime: str
    mode: int
    uid: int
    gid: int


@dataclass
class IntegrityChange:
    path: str
    status: str  # modified | added | missing | metadata
    old: IntegrityRecord | None = None
    new: IntegrityRecord | None = None

    @property
    def size_text(self) -> str:
        record = self.new or self.old
        return f"{record.size:,} bytes" if record else "-"

    @property
    def hash_prefix(self) -> str:
        record = self.new or self.old
        return record.sha256[:12] if record else "-"


@dataclass
class Yaramatch:
    rule: str
    namespace: str
    tags: list[str]
    meta: dict[str, Any]
    file: str
    offsets: list[int]
    strings: list[tuple[int, str]]


@dataclass
class ScanSummary:
    files_scanned: int = 0
    matches: list[Yaramatch] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0