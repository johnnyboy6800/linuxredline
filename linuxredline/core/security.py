"""Security helpers shared by collectors, scans and evidence handling.

The rules implemented here are deliberately small:

* IPs must be real IP addresses before they reach a URL.
* Paths supplied by the user or by a package are resolved and checked against an
  allowed root before being opened.
* Temporary artifacts are created private (``0700``/``0600``) and never in a
  predictable shared location.
* Secrets are redacted before being placed in errors or logs.
"""

from __future__ import annotations

from .i18n import t

import ipaddress
import os
import tempfile
from pathlib import Path
from typing import Any


class SecurityError(ValueError):
    """Raised when an input would escape an intended scope."""


def validate_ip(value: str) -> str:
    """Return a normalized IP address string or raise :class:`SecurityError`.

    IPv6 zone identifiers are rejected because the threat-intelligence services
    do not accept them and they can encode a local interface name.
    """

    if not isinstance(value, str):
        raise SecurityError(t("The IP address must be a string."))
    if "\x00" in value or any(char in value for char in "\n\r\t"):
        raise SecurityError(t("Invalid IP address."))
    candidate = value.strip()
    if not candidate or any(char in candidate for char in (" ", "\t")):
        raise SecurityError(t("Invalid IP address."))
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise SecurityError(t("Invalid IP address: {value}", value=repr(candidate))) from exc
    if address.version == 6 and address.scope_id:
        raise SecurityError(t("IPv6 address with a scope identifier is not accepted."))
    return str(address)


def redact_secret(value: Any, secret: str | None = None) -> str:
    """Redact *secret* (or a generic mask when it is not provided)."""

    text = str(value)
    if secret:
        text = text.replace(secret, "***REDACTED***")
    return text


def _within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def resolve_within(root: str | Path, name: str | os.PathLike[str]) -> Path:
    """Resolve *name* under *root*, rejecting traversal and symlink escapes.

    The final path may not exist (useful for writing), but every existing
    component must stay inside *root*.
    """

    root_path = Path(root).resolve()
    candidate = Path(name)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise SecurityError(t("Absolute paths or paths containing '..' are not allowed."))
    resolved = (root_path / candidate).resolve(strict=False)
    if not _within(resolved, root_path):
        raise SecurityError(t("The path is outside the allowed root."))
    return resolved


def ensure_private_directory(path: str | Path, mode: int = 0o700) -> Path:
    """Create *path* if needed and enforce owner-only permissions."""

    target = Path(path)
    target.mkdir(parents=True, exist_ok=True, mode=mode)
    try:
        os.chmod(target, mode)
    except OSError:
        # On some filesystems (e.g. certain network mounts) chmod is not
        # supported; the creation mode and umask still apply.
        pass
    return target


def ensure_private_file(path: str | Path, mode: int = 0o600) -> Path:
    """Create *path* if needed and enforce owner-only permissions."""

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(target, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, mode)
    os.close(fd)
    try:
        os.chmod(target, mode)
    except OSError:
        pass
    return target


def private_tempdir(prefix: str = "linuxredline-", base: str | Path | None = None) -> Path:
    """Create a private temporary directory (mode ``0700``)."""

    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(base) if base else None))


def is_inside(path: str | Path, root: str | Path) -> bool:
    """True when *path* resolves inside *root* (symlinks resolved)."""

    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except (ValueError, OSError):
        return False


def safe_file_stem(name: str, fallback: str = "file") -> str:
    """Return a single-path-component name safe for archives and filenames."""

    cleaned = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name).strip("._")
    return cleaned[:120] or fallback