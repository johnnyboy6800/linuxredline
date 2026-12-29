"""Linux persistence mechanism discovery.

The scanner is read-only.  It inspects systemd units/timers, cron, shell
initialization, SSH authorized keys and desktop autostart entries.  Findings
include permissions, ownership, timestamps and human-readable indicators; they
are not malware verdicts.
"""

from __future__ import annotations

from .i18n import t

import base64
import configparser
import grp
import hashlib
import os
import pwd
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from .errors import OperationCancelled
from .models import PersistenceFinding

Progress = Callable[[str, int, int], None]

HOME = Path.home()

DEFAULT_ROOTS: dict[str, list[str]] = {
    "systemd_system": [
        "/etc/systemd/system",
        "/lib/systemd/system",
        "/usr/lib/systemd/system",
    ],
    "systemd_user": [
        str(HOME / ".config/systemd/user"),
        "/etc/systemd/user",
    ],
    "cron": [
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron/crontabs",
        "/etc/crontab",
    ],
    "shell": [
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/profile.d",
        str(HOME / ".bashrc"),
        str(HOME / ".bash_profile"),
        str(HOME / ".profile"),
        str(HOME / ".zshrc"),
        str(HOME / ".config/fish/config.fish"),
    ],
    "ssh": [str(HOME / ".ssh/authorized_keys")],
    "autostart": [
        str(HOME / ".config/autostart"),
        "/etc/xdg/autostart",
    ],
}

UNIT_SUFFIXES = (".service", ".timer", ".socket")
SHELL_PATTERNS = [
    (re.compile(r"curl\b[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE), "remote download piped into a shell"),
    (re.compile(r"wget\b[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE), "remote download piped into a shell"),
    (re.compile(r"base64\s+(?:-d|--decode)[^\n|]*\|", re.IGNORECASE), "base64 decoding in a pipeline"),
    (re.compile(r"\b(?:nc|ncat|socat)\b[^\n]*\s-e\s", re.IGNORECASE), "possible reverse shell"),
    (re.compile(r"chmod\s+[^\n]*(?:\+x|X)[^\n]*\s/(?:tmp|var/tmp|dev/shm)/", re.IGNORECASE), "executable in a temporary directory"),
    (re.compile(r"/tmp/[^\s]*", re.IGNORECASE), "reference to a path in /tmp"),
]
CURL_PIPE = re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE)
TEMP_PATH = re.compile(r"(?<![\w/])(?:/tmp|/var/tmp|/dev/shm)/[^\s|;&]*")




def _in_temp(path: str) -> bool:
    return any(path == d or path.startswith(d + "/") for d in ("/tmp", "/var/tmp", "/dev/shm"))


def _parse_unit(text: str) -> dict[str, list[tuple[str, str]]]:
    """Parse a systemd unit keeping every repeated key (ExecStart*, OnCalendar...)."""
    sections: dict[str, list[tuple[str, str]]] = {}
    current: list[tuple[str, str]] | None = None
    pending = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith(("#", ";")):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line, pending = pending + line, ""
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1], [])
        elif current is not None and "=" in line:
            key, value = line.split("=", 1)
            current.append((key.strip(), value.strip()))
    return sections


def _meta(path: str) -> tuple[str, str, int, str, int, int]:
    st = os.stat(path)
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    return owner, group, stat.S_IMODE(st.st_mode), mtime, st.st_uid, st.st_gid


def _finding(
    severity: str,
    kind: str,
    name: str,
    location: str,
    details: str,
    indicators: list[str],
    enabled: bool | None = None,
    line_number: int | None = None,
) -> PersistenceFinding:
    owner, group, mode, mtime, _, _ = _meta(location)
    return PersistenceFinding(
        severity=severity,
        kind=kind,
        name=name,
        location=location,
        owner=owner,
        group=group,
        mode=mode,
        mtime=mtime,
        details=details,
        indicators=indicators,
        enabled=enabled,
        line_number=line_number,
    )


def _read(path: str, limit: int = 512 * 1024) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _enabled_units(roots: Iterable[str]) -> set[str]:
    enabled: set[str] = set()
    for root in roots:
        wants_dirs = [os.path.join(root, dirpath) for dirpath, _, _ in os.walk(root)]
        for wants in wants_dirs:
            if not wants.endswith(".wants"):
                continue
            try:
                for entry in os.scandir(wants):
                    if entry.is_symlink() or entry.is_file():
                        enabled.add(entry.name)
            except OSError:
                continue
    # Also consider units with an [Install] section that are commonly enabled.
    return enabled


class PersistenceScanner:
    def __init__(self, roots: dict[str, list[str]] | None = None) -> None:
        self.roots = {key: list(value) for key, value in (roots or DEFAULT_ROOTS).items()}

    def scan(self, cancel_event=None, progress: Progress | None = None) -> list[PersistenceFinding]:
        findings: list[PersistenceFinding] = []
        enabled = _enabled_units(
            [path for path in self.roots.get("systemd_system", []) + self.roots.get("systemd_user", []) if os.path.isdir(path)]
        )
        steps = (
            ("systemd", lambda: self._systemd(enabled)),
            ("cron", self._cron),
            ("shell", self._shell),
            ("ssh", self._ssh),
            ("autostart", self._autostart),
        )
        total = len(steps)
        if progress:
            progress("preparing", 0, total)
        for index, (label, step) in enumerate(steps, start=1):
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled(f"Persistence scan cancelled ({label}).")
            findings.extend(step())
            if progress:
                progress(label, index, total)
        findings.sort(key=lambda item: (item.kind, item.location.lower(), item.name.lower()))
        return findings

    # ---------- systemd ----------
    def _systemd(self, enabled: set[str]) -> list[PersistenceFinding]:
        findings: list[PersistenceFinding] = []
        seen: set[str] = set()
        for kind in ("systemd_system", "systemd_user"):
            for root in self.roots.get(kind, []):
                if not os.path.isdir(root):
                    continue
                for dirpath, _, filenames in os.walk(root):
                    for filename in sorted(filenames):
                        if not filename.endswith(UNIT_SUFFIXES):
                            continue
                        path = os.path.join(dirpath, filename)
                        text = _read(path)
                        if not text.strip():
                            continue
                        sections = _parse_unit(text)
                        if not sections:
                            continue
                        real = os.path.realpath(path)
                        if real in seen:  # /lib is a symlink to /usr/lib on merged-usr systems
                            continue
                        seen.add(real)
                        path = real
                        unit = filename
                        is_enabled = unit in enabled
                        exec_lines = [
                            f"{section}.{key}={value}"
                            for section in ("Service", "Timer", "Socket")
                            for key, value in sections.get(section, [])
                            if key.startswith("Exec") and value
                        ]
                        schedule = "; ".join(
                            f"{key}={value}"
                            for key, value in sections.get("Timer", [])
                            if key in {"OnCalendar", "OnUnitActiveSec", "OnBootSec", "OnStartupSec"}
                        )
                        description = dict(sections.get("Unit", [])).get("Description", "")
                        commands = [line.split("=", 1)[-1].strip() for line in exec_lines]
                        indicators: list[str] = []
                        severity = "low"
                        executable_paths: list[str] = []
                        for command in commands:
                            cleaned = command.lstrip("-@:+!").strip()
                            match = re.match(r"^(/[^\s]+)", cleaned)
                            if match:
                                executable_paths.append(match.group(1))
                            if CURL_PIPE.search(cleaned):
                                severity = "high"
                                indicators.append(t("Command downloads and runs remote content (curl/wget | shell)."))
                            elif TEMP_PATH.search(cleaned):
                                severity = "high" if severity in ("low", "info") else severity
                                indicators.append(t("Executes or references a path in a temporary directory."))
                        if executable_paths and any(_in_temp(path) for path in executable_paths):
                            severity = "high"
                            indicators.append(t("ExecStart points to /tmp, /var/tmp or /dev/shm."))
                        try:
                            mode = os.stat(path).st_mode & 0o7777
                            if mode & 0o022:
                                severity = "high" if severity == "low" else severity
                                indicators.append(t("Unit is writable by group/others."))
                        except OSError:
                            pass
                        if re.search(r"OnCalendar=(?:minutely|[^;]*\*:\*)", schedule):
                            indicators.append(t("Timer with frequent execution (every minute or more)."))
                        if not indicators:
                            indicators.append(
                                t("Startup unit found; confirm it is expected on this host.")
                            )
                        details_bits = [bit for bit in (description, schedule, *exec_lines) if bit]
                        findings.append(
                            _finding(
                                severity,
                                "systemd",
                                unit,
                                path,
                                " | ".join(details_bits)[:2000] or t("Systemd unit."),
                                indicators,
                                enabled=is_enabled,
                            )
                        )
        return findings

    # ---------- cron ----------
    def _cron(self) -> list[PersistenceFinding]:
        findings: list[PersistenceFinding] = []
        for root in self.roots.get("cron", []):
            if os.path.isfile(root):
                files = [root]
            elif os.path.isdir(root):
                try:
                    names = sorted(os.listdir(root))
                except OSError:
                    continue
                files = [os.path.join(root, name) for name in names if os.path.isfile(os.path.join(root, name))]
            else:
                continue
            for path in files:
                text = _read(path)
                if not text.strip():
                    continue
                period = os.path.basename(os.path.dirname(path)).removeprefix("cron.")
                if period in ("hourly", "daily", "weekly", "monthly", "yearly"):
                    findings.append(self._cron_script(path, period, text))
                    continue
                file_has_user = (
                    root == "/etc/crontab"
                    or os.path.basename(root) in {"cron.d", "crontabs"}
                    or os.path.basename(os.path.dirname(path)) == "cron.d"
                )
                for number, raw in enumerate(text.splitlines(), start=1):
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
                        continue
                    if line.startswith("@"):
                        tokens = line.split()
                        if file_has_user:
                            if len(tokens) < 3:
                                continue
                            schedule, user, command = tokens[0], tokens[1], " ".join(tokens[2:])
                        else:
                            if len(tokens) < 2:
                                continue
                            schedule, user, command = tokens[0], "", " ".join(tokens[1:])
                    else:
                        parts = line.split(None, 6 if file_has_user else 5)
                        required = 7 if file_has_user else 6
                        if len(parts) < required:
                            continue
                        if file_has_user:
                            schedule, user, command = " ".join(parts[:5]), parts[5], parts[6]
                        else:
                            schedule, user, command = " ".join(parts[:5]), "", parts[5]
                    indicators: list[str] = []
                    severity = "low"
                    if CURL_PIPE.search(command):
                        severity = "high"
                        indicators.append(t("Task downloads and runs remote content."))
                    if TEMP_PATH.search(command):
                        severity = "high" if severity == "low" else severity
                        indicators.append(t("Command references a temporary directory."))
                    if re.search(r"base64\s+(?:-d|--decode)", command, re.IGNORECASE):
                        severity = "high" if severity == "low" else severity
                        indicators.append(t("Command decodes base64 before running."))
                    if re.search(r"\b(?:nc|ncat|socat)\b", command, re.IGNORECASE):
                        severity = "high" if severity == "low" else severity
                        indicators.append(t("Command uses a potentially suspicious network/proxy tool."))
                    if schedule.startswith("@reboot"):
                        indicators.append(t("Runs at boot."))
                    try:
                        mode = os.stat(path).st_mode & 0o7777
                        if mode & 0o022:
                            severity = "high"
                            indicators.append(t("Cron file is writable by group/others."))
                    except OSError:
                        pass
                    if not indicators:
                        indicators.append(t("Cron entry found; confirm its owner and purpose."))
                    name = f"{os.path.basename(path)}: {schedule}"
                    findings.append(
                        _finding(
                            severity,
                            "cron",
                            name,
                            path,
                            f"user={user or '-'} | command={command}"[:2000],
                            indicators,
                            line_number=number,
                        )
                    )
        return findings

    def _cron_script(self, path: str, period: str, text: str) -> PersistenceFinding:
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        indicators: list[str] = []
        severity = "low"
        for pattern, reason in SHELL_PATTERNS:
            if pattern.search(code):
                severity = "high" if CURL_PIPE.search(code) else "medium"
                note = t("Pattern: {reason}.", reason=t(reason))
                if note not in indicators:
                    indicators.append(note)
        if os.stat(path).st_mode & 0o022:
            severity = "high"
            indicators.append(t("Cron script is writable by group/others."))
        if not indicators:
            indicators.append(t("Periodic cron script; confirm its owner and purpose."))
        return _finding(severity, "cron", f"{os.path.basename(path)}: {period}", path, text[:2000], indicators)

    # ---------- shell initialization ----------
    def _shell(self) -> list[PersistenceFinding]:
        findings: list[PersistenceFinding] = []
        seen: set[str] = set()
        for root in self.roots.get("shell", []):
            if os.path.isfile(root):
                files = [root]
            elif os.path.isdir(root):
                try:
                    files = [
                        os.path.join(root, name)
                        for name in sorted(os.listdir(root))
                        if os.path.isfile(os.path.join(root, name)) and name.endswith((".sh", ".fish", ".bash"))
                    ]
                except OSError:
                    continue
            else:
                continue
            for path in files:
                if path in seen:
                    continue
                seen.add(path)
                text = _read(path)
                if not text.strip():
                    continue
                lines = text.splitlines()
                matched = 0
                for number, line in enumerate(lines, start=1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    for pattern, reason in SHELL_PATTERNS:
                        if pattern.search(line):
                            indicators = [t("Pattern: {reason}.", reason=t(reason)), t("Check the context, author and origin of the line.")]
                            severity = "high" if CURL_PIPE.search(line) else "medium"
                            if TEMP_PATH.search(line):
                                severity = "high" if severity == "low" else severity
                            findings.append(
                                _finding(
                                    severity,
                                    "shell",
                                    os.path.basename(path),
                                    path,
                                    f"{t('Line')} {number}: {line.strip()}"[:2000],
                                    indicators,
                                    line_number=number,
                                )
                            )
                            matched += 1
                            break
                if matched == 0:
                    # A clean initialization file is not a finding; only suspicious lines are.
                    continue
        return findings

    # ---------- SSH authorized keys ----------
    def _ssh(self) -> list[PersistenceFinding]:
        findings: list[PersistenceFinding] = []
        for path in self.roots.get("ssh", []):
            if not os.path.isfile(path):
                continue
            text = _read(path)
            if not text.strip():
                continue
            for number, raw in enumerate(text.splitlines(), start=1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                known_types = {
                    "ssh-ed25519",
                    "ssh-rsa",
                    "ecdsa-sha2-nistp256",
                    "ecdsa-sha2-nistp384",
                    "ecdsa-sha2-nistp521",
                    "sk-ssh-ed25519@openssh.com",
                    "sk-ecdsa-sha2-nistp256@openssh.com",
                }
                if parts[0] in known_types:
                    options = ""
                    key_type, key_blob = parts[0], parts[1]
                elif len(parts) >= 3:
                    options, key_type, key_blob = parts[0], parts[1], parts[2]
                else:
                    continue
                try:
                    blob = base64.b64decode(key_blob, validate=True)
                    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                except Exception:
                    fingerprint = f"invalid-{number}"
                comment = " ".join(parts[3 if options else 2:])
                indicators = [t("Authorized key on record; confirm its owner and purpose.")]
                if options and "command=" in options:
                    indicators.append(t("Key with a forced command (command=)."))
                try:
                    mode = os.stat(path).st_mode & 0o7777
                    if mode & 0o022:
                        indicators.append(t("authorized_keys file is writable by group/others."))
                except OSError:
                    pass
                findings.append(
                    _finding(
                        "medium",
                        "ssh",
                        fingerprint,
                        path,
                        f"type={key_type} comment={comment} options={options or '-'}"[:2000],
                        indicators,
                        line_number=number,
                    )
                )
        return findings

    # ---------- desktop autostart ----------
    def _autostart(self) -> list[PersistenceFinding]:
        findings: list[PersistenceFinding] = []
        for root in self.roots.get("autostart", []):
            if not os.path.isdir(root):
                continue
            for dirpath, _, filenames in os.walk(root):
                for filename in sorted(filenames):
                    if not filename.endswith(".desktop"):
                        continue
                    path = os.path.join(dirpath, filename)
                    text = _read(path)
                    if not text.strip():
                        continue
                    parser = configparser.ConfigParser(interpolation=None)
                    try:
                        parser.read_string(text)
                    except configparser.Error:
                        continue
                    if not parser.has_section("Desktop Entry"):
                        continue
                    entry = parser["Desktop Entry"]
                    exec_value = entry.get("Exec", "")
                    hidden = entry.get("Hidden", "false").lower() == "true"
                    indicators: list[str] = []
                    severity = "low"
                    if CURL_PIPE.search(exec_value):
                        severity = "high"
                        indicators.append(t("Runs remote content downloaded by curl/wget."))
                    if TEMP_PATH.search(exec_value):
                        severity = "high" if severity == "low" else severity
                        indicators.append(t("Executes or references a path in a temporary directory."))
                    if hidden:
                        indicators.append(t("Entry marked as Hidden=true."))
                    try:
                        mode = os.stat(path).st_mode & 0o7777
                        if mode & 0o022:
                            severity = "high"
                            indicators.append(t(".desktop file is writable by group/others."))
                    except OSError:
                        pass
                    if not indicators:
                        indicators.append(t("Desktop autostart found; confirm whether it is expected."))
                    findings.append(
                        _finding(
                            severity,
                            "autostart",
                            filename,
                            path,
                            f"Exec={exec_value} | Hidden={str(hidden).lower()}"[:2000],
                            indicators,
                        )
                    )
        return findings