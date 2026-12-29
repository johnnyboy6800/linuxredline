"""First-run checks and persistent onboarding state.

The wizard is intentionally non-destructive: optional API keys can be left
empty, and no external service is contacted during setup.
"""

from __future__ import annotations

import importlib
import importlib.metadata as metadata
import os
import tempfile
from pathlib import Path
from typing import Any

from ..config import Config

DEPENDENCIES = {
    "PySide6": "PySide6",
    "psutil": "psutil",
    "yara": "yara-python",
    "cryptography": "cryptography",
    "jinja2": "Jinja2",
}


def _dependency_check(module_name: str, distribution: str) -> dict[str, Any]:
    try:
        importlib.import_module(module_name)
        version = importlib.metadata.version(distribution)
        return {"name": module_name, "ok": True, "detail": f"version {version}"}
    except (ImportError, metadata.PackageNotFoundError):
        return {"name": module_name, "ok": False, "detail": "not installed"}


def _directory_writable(path: Path) -> tuple[bool, str]:
    if not path.exists():
        return False, "will be created on first run"
    if not path.is_dir():
        return False, "not a directory"
    if not os.access(path, os.W_OK | os.X_OK):
        return False, "no write permission"
    try:
        with tempfile.NamedTemporaryFile(dir=path, prefix=".lr-check-", delete=True):
            pass
        return True, "ok"
    except OSError as exc:
        return False, str(exc)


def first_run_checks(config: Config) -> list[dict[str, Any]]:
    checks = [_dependency_check(module, distribution) for module, distribution in DEPENDENCIES.items()]
    for label, key in (
        ("Configuration", config.path.parent),
        ("Investigations", Path(config.get("investigation_dir"))),
        ("Evidence", Path(config.get("evidence_dir"))),
        ("Reports", Path(config.get("report_dir"))),
    ):
        ok, detail = _directory_writable(Path(key))
        checks.append({"name": label, "ok": ok, "detail": detail})
    return checks


def complete_onboarding(
    config: Config,
    investigation_dir: str | Path,
    monitor_dirs: list[str],
    monitor_interval_ms: int,
    virustotal_key: str = "",
    abuseipdb_key: str = "",
    allow_external_lookup: bool = False,
) -> dict[str, Any]:
    """Persist the wizard choices and mark first run as complete."""

    investigation = Path(investigation_dir).expanduser()
    investigation.mkdir(parents=True, exist_ok=True, mode=0o700)
    config.set("investigation_dir", str(investigation))
    config.set("monitor_dirs", [str(Path(path).expanduser()) for path in monitor_dirs])
    config.set("monitor_interval_ms", max(500, int(monitor_interval_ms)))
    config.set("virustotal_api_key", virustotal_key.strip())
    config.set("abuseipdb_api_key", abuseipdb_key.strip())
    config.set("allow_external_lookup", bool(allow_external_lookup))
    config.set("onboarding_completed", True)
    config.ensure_directories()
    config.save()
    return {
        "investigation_dir": str(investigation),
        "monitor_dirs": config.get("monitor_dirs"),
        "monitor_interval_ms": config.get("monitor_interval_ms"),
        "onboarding_completed": True,
    }