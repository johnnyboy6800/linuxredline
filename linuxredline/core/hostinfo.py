"""Host identification and live resource sampling.

All values come from the running system (psutil, /proc, /etc/os-release).  The
module never returns hard-coded sample data.
"""

from __future__ import annotations

import os
import platform
import pwd
import time
from pathlib import Path

import psutil

from .models import DiskUsage, HostInfo


def _distro() -> tuple[str, str]:
    name = "Linux"
    version = ""
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("NAME="):
                name = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("VERSION_ID="):
                version = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    if name == "Linux":
        name = platform.system() or "Linux"
    return name, version


def _disks() -> list[DiskUsage]:
    disks: list[DiskUsage] = []
    seen_mounts: set[str] = set()
    for partition in psutil.disk_partitions(all=False):
        mount = partition.mountpoint
        if mount in seen_mounts or partition.fstype in {"proc", "sysfs", "devtmpfs", "tmpfs", "squashfs"}:
            continue
        seen_mounts.add(mount)
        try:
            usage = psutil.disk_usage(mount)
        except (PermissionError, OSError):
            continue
        disks.append(
            DiskUsage(
                device=partition.device,
                mount=mount,
                total=usage.total,
                used=usage.used,
                free=usage.free,
                percent=usage.percent,
            )
        )
    # Always include the root filesystem, even if filtered above.
    if not any(d.mount == "/" for d in disks):
        usage = psutil.disk_usage("/")
        disks.insert(0, DiskUsage("/", "/", usage.total, usage.used, usage.free, usage.percent))
    return disks


def _username() -> str:
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


def collect() -> HostInfo:
    mem = psutil.virtual_memory()
    try:
        connections = len(psutil.net_connections(kind="inet"))
    except (psutil.AccessDenied, psutil.Error):
        connections = 0
    try:
        process_count = len(psutil.pids())
    except psutil.Error:
        process_count = 0
    net = psutil.net_io_counters()
    distro, version = _distro()
    return HostInfo(
        hostname=os.uname().nodename,
        distro=distro,
        distro_version=version,
        kernel=platform.release(),
        username=_username(),
        uptime_seconds=max(0.0, time.time() - psutil.boot_time()),
        cpu_percent=psutil.cpu_percent(interval=None),
        memory_total=mem.total,
        memory_available=mem.available,
        memory_percent=mem.percent,
        disks=_disks(),
        process_count=process_count,
        connection_count=connections,
        net_bytes_sent=net.bytes_sent,
        net_bytes_received=net.bytes_recv,
    )


def prime_counters() -> None:
    """Call once at startup so the first CPU percentage is not zero."""
    psutil.cpu_percent(interval=None)
