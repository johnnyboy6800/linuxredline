"""Persistent configuration stored outside the repository.

The configuration file is created with mode 0600 because threat-intelligence
API keys may be stored there.  Secrets are never included in reports, evidence
manifests or logs.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
from pathlib import Path
from typing import Any

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "linuxredline"
CONFIG_PATH = DATA_DIR / "config.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "dashboard_refresh_ms": 5000,
    "process_refresh_ms": 2000,
    "monitor_interval_ms": 2000,
    "monitor_dirs": ["/tmp", "/var/tmp"],
    "integrity_paths": ["/etc", "/usr/local/bin", "/usr/local/sbin"],
    "integrity_exclusions": ["/etc/ssl/private", "/etc/mtab", "/proc", "/sys", "/dev"],
    "integrity_max_file_size": 50 * 1024 * 1024,
    "yara_rules_dir": str(APP_DIR / "rules"),
    "yara_paths": ["/tmp", "/var/tmp"],
    "yara_max_file_size": 64 * 1024 * 1024,
    "yara_timeout_seconds": 30,
    "scan_process_executables": False,
    "virustotal_api_key": "",
    "abuseipdb_api_key": "",
    "allow_external_lookup": False,
    "db_path": str(DATA_DIR / "linuxredline.db"),
    "evidence_dir": str(DATA_DIR / "evidence"),
    "report_dir": str(DATA_DIR / "reports"),
    "analyst": "",
    "language": "en",
    "signing_key_path": str(DATA_DIR / "keys" / "manifest-signing.pem"),
    "investigation_dir": str(DATA_DIR / "investigations"),
    "onboarding_completed": False,
    "notification_preferences": {
        "process": True,
        "file": True,
        "network": True,
        "persistence": True,
        "yara": True,
        "dedupe_seconds": 300,
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


class Config:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path or CONFIG_PATH)
        self.data: dict[str, Any] = _deep_merge(DEFAULT_CONFIG, self._read())
        for key, default in DEFAULT_CONFIG.items():  # tolerate hand-edited files
            if not isinstance(self.data.get(key), type(default)):
                self.data[key] = copy.copy(default)
        if not Path(self.data["yara_rules_dir"]).is_dir():
            self.data["yara_rules_dir"] = DEFAULT_CONFIG["yara_rules_dir"]
        # API keys live in this file; tighten an existing world/group-readable file.
        try:
            if self.path.is_file():
                os.chmod(self.path, 0o600)
        except OSError:
            pass
        self._overrides: dict[str, Any] = {}

    def _read(self) -> dict:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return {}

    def get(self, key: str, default: Any = None) -> Any:
        return self._overrides.get(key, self.data.get(key, default))

    def set(self, key: str, value: Any) -> None:
        self.data[key] = value

    def override(self, key: str, value: Any) -> None:
        """Value used for this run only; never written to disk."""
        self._overrides[key] = value

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(prefix=".config-", dir=self.path.parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(self.data, handle, indent=2, sort_keys=True)
                handle.write("\n")
            os.replace(tmp, self.path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def ensure_directories(self) -> None:
        for key in ("db_path", "evidence_dir", "report_dir", "investigation_dir"):
            target = Path(self.get(key))
            (target.parent if key == "db_path" else target).mkdir(parents=True, exist_ok=True, mode=0o700)