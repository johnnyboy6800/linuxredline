"""Process enumeration, SHA-256 caching and forensic heuristics.

Heuristics are intentionally explicit: each result explains the observable
evidence and a recommendation.  A finding is an investigation lead, never an
automated malware verdict.
"""

from __future__ import annotations

from .i18n import t

import hashlib
import os
import shlex
import threading
import time
from typing import Iterable

import psutil

from .models import ConnectionInfo, ProcessFinding, ProcessInfo

TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
STANDARD_EXE_DIRS = {
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/libexec",
}
DOWNLOAD_RUNNERS = {"curl", "wget", "ftp", "tftp", "socat", "nc", "ncat"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_HASH_CACHE: dict[tuple[str, int, int], str] = {}
_HASH_LOCK = threading.Lock()


def _is_standard(path: str) -> bool:
    if not path:
        return False
    return any(path == d or path.startswith(d + "/") for d in STANDARD_EXE_DIRS)


def _in_temp(path: str) -> bool:
    return any(path == d or path.startswith(d + "/") for d in TEMP_DIRS)


def _script_argument(cmdline: str, cwd: str = "") -> str | None:
    try:
        args = shlex.split(cmdline)
    except ValueError:
        args = cmdline.split()
    for arg in args[1:]:
        if arg.startswith("-") or not arg:
            continue
        # Relative paths belong to the inspected process, not to LinuxRedline.
        if not os.path.isabs(arg):
            if not cwd:
                continue
            arg = os.path.normpath(os.path.join(cwd, arg))
        if os.path.isfile(arg):
            return arg
    return None


def _file_mode(path: str) -> tuple[int, bool, bool]:
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return 0, False, False
    return mode, bool(mode & 0o4000), bool(mode & 0o2000)


def hash_file(path: str, use_cache: bool = True) -> str:
    """Return the SHA-256 of *path*, cached by (path, size, mtime_ns)."""
    if not path:
        raise ValueError("Empty path.")
    stat = os.stat(path)
    key = (path, stat.st_size, stat.st_mtime_ns)
    if use_cache:
        with _HASH_LOCK:
            cached = _HASH_CACHE.get(key)
        if cached:
            return cached
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    value = digest.hexdigest()
    if use_cache and len(_HASH_CACHE) < 5000:
        with _HASH_LOCK:
            _HASH_CACHE[key] = value
    return value


def process_from_psutil(process: psutil.Process) -> ProcessInfo:
    with process.oneshot():
        pid = process.pid
        ppid = process.ppid()
        name = process.name()
        try:
            exe = process.exe()
        except (psutil.AccessDenied, psutil.ZombieProcess):
            exe = ""
        try:
            cmdline = " ".join(process.cmdline())
        except (psutil.AccessDenied, psutil.ZombieProcess):
            cmdline = ""
        try:
            username = process.username()
        except (psutil.AccessDenied, psutil.ZombieProcess):
            username = ""
        try:
            cpu = process.cpu_percent(None)
        except psutil.Error:
            cpu = 0.0
        try:
            memory = process.memory_info()
        except psutil.Error:
            memory = None
        memory_percent = 0.0
        try:
            memory_percent = process.memory_percent()
        except psutil.Error:
            pass
        try:
            status = process.status()
        except psutil.Error:
            status = "unknown"
        try:
            create_time = process.create_time()
        except psutil.Error:
            create_time = time.time()
        try:
            threads = process.num_threads()
        except psutil.Error:
            threads = 0
        try:
            uids = process.uids()
            gids = process.gids()
            uid, gid = uids.real, gids.real
        except psutil.Error:
            uid, gid = 0, 0
        mode, setuid, setgid = _file_mode(exe) if exe else (0, False, False)
        return ProcessInfo(
            pid=pid,
            ppid=ppid,
            name=name,
            exe=exe,
            cmdline=cmdline,
            username=username,
            cpu_percent=float(cpu),
            memory_rss=int(getattr(memory, "rss", 0)),
            memory_percent=float(memory_percent),
            status=status,
            create_time=float(create_time),
            num_threads=int(threads),
            uid=int(uid),
            gid=int(gid),
            mode=mode,
            is_setuid=setuid,
            is_setgid=setgid,
        )


class ProcessCollector:
    """Collect snapshots while retaining per-process CPU deltas."""

    def __init__(self) -> None:
        self._previous: dict[int, tuple[float, float]] = {}

    def collect(self, filter_text: str = "") -> list[ProcessInfo]:
        now = time.monotonic()
        needle = filter_text.strip().casefold()
        result: list[ProcessInfo] = []
        alive: set[int] = set()
        for process in psutil.process_iter(["pid"]):
            pid = process.pid
            try:
                info = process_from_psutil(process)
                try:
                    cpu_times = process.cpu_times()
                    total = cpu_times.user + cpu_times.system
                except psutil.Error:
                    total = None
                if total is not None:
                    previous = self._previous.get(pid)
                    if previous and now > previous[0]:
                        elapsed = max(0.001, now - previous[0])
                        delta = max(0.0, total - previous[1])
                        info.cpu_percent = min(100000.0, (delta / elapsed) * 100.0)
                    self._previous[pid] = (now, total)
                alive.add(pid)
                if needle:
                    haystack = " ".join(
                        [str(info.pid), info.name, info.exe, info.cmdline, info.username]
                    ).casefold()
                    if needle not in haystack:
                        continue
                result.append(info)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
        self._previous = {pid: value for pid, value in self._previous.items() if pid in alive}
        result.sort(key=lambda item: item.pid)
        return result


def collect_processes(filter_text: str = "") -> list[ProcessInfo]:
    """Convenience snapshot using a fresh collector (CPU values may be zero)."""
    return ProcessCollector().collect(filter_text)


def assess_process(
    process: ProcessInfo,
    processes: dict[int, ProcessInfo] | None = None,
    connections: Iterable[ConnectionInfo] | None = None,
) -> list[ProcessFinding]:
    """Return investigation leads with the evidence behind each one."""
    findings: list[ProcessFinding] = []
    exe = process.exe or ""
    try:
        cwd = os.readlink(f"/proc/{process.pid}/cwd")
    except OSError:
        cwd = ""
    script = _script_argument(process.cmdline, cwd) if process.cmdline else None
    suspicious_executables = [path for path in (exe, script) if path and _in_temp(path)]

    def add(severity: str, category: str, title: str, reason: str, recommendation: str) -> None:
        findings.append(
            ProcessFinding(
                severity=severity,
                category=category,
                title=title,
                reason=reason,
                recommendation=recommendation,
                process=process,
            )
        )

    if suspicious_executables:
        locations = ", ".join(dict.fromkeys(suspicious_executables))
        add(
            "medium",
            "Temporary execution",
            t("Executable or script in a temporary directory"),
            t("The process executes {locations}. Directories such as /tmp, /var/tmp and /dev/shm are "
              "writable by other users and are used by malware, but also by legitimate tools.",
              locations=locations),
            t("Check the binary signature, SHA-256 hash, download origin and process parent."),
        )

    if exe.endswith(" (deleted)"):
        # A replaced package binary is common; a removed temporary one is not.
        add(
            "high" if _in_temp(exe) or not _is_standard(exe) else "low",
            "Removed binary",
            t("Deleted executable still running"),
            t("{exe} no longer exists on disk. Package updates cause this, but malware also "
              "deletes itself after starting.", exe=exe.removesuffix(" (deleted)")),
            t("Recover the binary from /proc/<pid>/exe before terminating the process and compare the hash."),
        )

    if exe:
        mode, setuid, setgid = process.mode, process.is_setuid, process.is_setgid
        if setuid or setgid:
            add(
                "high",
                "Elevated permissions",
                t("Setuid/setgid binary running"),
                t("{exe} runs with elevated credentials (mode={mode}). This may be legitimate for system "
                  "packages, but requires verification.", exe=exe, mode=oct(mode)),
                t("Confirm the source package, signature and hash; investigate why the binary was executed."),
            )

    if exe and not _is_standard(exe):
        try:
            dir_stat = os.stat(os.path.dirname(exe) or ".")
        except OSError:
            dir_stat = None
        if dir_stat is not None:
            world_writable = bool(dir_stat.st_mode & 0o002)
            group_writable = bool(dir_stat.st_mode & 0o020) and dir_stat.st_gid != 0
            if world_writable:
                add(
                    "medium",
                    "Writable location",
                    t("Executable in a world-writable directory"),
                    t("{directory} is writable by other users (mode={mode}). An attacker could replace the binary.",
                      directory=os.path.dirname(exe), mode=oct(dir_stat.st_mode & 0o777)),
                    t("Check directory permissions, recent files and the executable hash."),
                )
            elif group_writable:
                add(
                    "low",
                    "Writable location",
                    t("Executable in a group-writable directory"),
                    t("{directory} is writable by a non-root group (mode={mode}). This is common in user profiles.",
                      directory=os.path.dirname(exe), mode=oct(dir_stat.st_mode & 0o777)),
                    t("Confirm the path is expected for the application; prioritize if there are external connections."),
                )

    if (process.cpu_percent or 0) >= 80 or (process.memory_percent or 0) >= 40:
        add(
            "medium",
            "Resource usage",
            t("Abnormal CPU or memory usage"),
            t("CPU={cpu}% and memory={memory}% ({rss} MB RSS). Legitimate loads can also cause this.",
              cpu=f"{process.cpu_percent:.1f}", memory=f"{process.memory_percent:.1f}",
              rss=f"{process.memory_rss / 1024 / 1024:.1f}"),
            t("Compare with the process history, check children/args and monitor the peak duration."),
        )

    if processes:
        parent = processes.get(process.ppid)
        if parent and parent.name in DOWNLOAD_RUNNERS and exe and not _is_standard(exe):
            add(
                "high",
                "Suspicious relationship",
                t("Process started by a download tool"),
                t("Process {pid} ({name}) was started by {ppid} ({parent}), a download/execution tool, "
                  "and the executable is not in standard system directories.",
                  pid=process.pid, name=process.name, ppid=parent.pid, parent=parent.name),
                t("Trace the parent command chain and network; check shell logs and history."),
            )

    external = [
        connection
        for connection in (connections or [])
        if connection.pid == process.pid
        and connection.remote_port
        and connection.is_external
        and connection.status in {"ESTABLISHED", "SYN_SENT"}
    ]
    if external:
        endpoints = ", ".join(dict.fromkeys(connection.endpoint for connection in external[:5]))
        add(
            "medium",
            "Network",
            t("Active external connections"),
            t("The process has {count} active external connection(s): {endpoints}. Legitimate connections "
              "are common; the destination must be assessed.", count=len(external), endpoints=endpoints),
            t("Check the destination with threat intelligence, the parent process and network history."),
        )

    findings.sort(key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.category))
    return findings


def _parent_info(pid: int) -> ProcessInfo | None:
    try:
        return process_from_psutil(psutil.Process(pid))
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


def load_process_details(pid: int) -> dict:
    """Read detailed, access-dependent data for one process.

    Returns a dict; on fatal errors includes ``error`` so the UI can display it
    instead of crashing.
    """
    try:
        process = psutil.Process(pid)
        info = process_from_psutil(process)
        parent = _parent_info(info.ppid)
        children: list[ProcessInfo] = []
        try:
            for child in process.children(recursive=False):
                try:
                    children.append(process_from_psutil(child))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        open_files: list[str] = []
        try:
            open_files = [item.path for item in process.open_files()]
        except (psutil.AccessDenied, psutil.Error):
            pass
        connections: list[ConnectionInfo] = []
        try:
            for connection in getattr(process, "net_connections", process.connections)():
                connections.append(
                    ConnectionInfo(
                        family="IPv6" if connection.family == 10 else "IPv4",
                        protocol="TCP" if connection.type == 1 else "UDP" if connection.type == 2 else "OTHER",
                        local_address=f"{connection.laddr[0]}:{connection.laddr[1]}" if connection.laddr else "-",
                        remote_address=f"{connection.raddr[0]}:{connection.raddr[1]}" if connection.raddr else "",
                        status=connection.status or "NONE",
                        pid=pid,
                        process_name=info.name,
                        uid=None,
                    )
                )
        except (psutil.AccessDenied, psutil.Error):
            pass
        sha256 = None
        # /proc/<pid>/exe still works when the file was deleted or replaced.
        image = info.exe if info.exe and os.path.exists(info.exe) else f"/proc/{pid}/exe"
        if info.exe:
            try:
                sha256 = hash_file(image, use_cache=image == info.exe)
            except OSError:
                sha256 = None
        return {
            "info": info,
            "parent": parent,
            "children": children,
            "open_files": open_files,
            "connections": connections,
            "sha256": sha256,
            "error": None,
        }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as exc:
        return {"error": t("Process not accessible: {error}", error=exc)}