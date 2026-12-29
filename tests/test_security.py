"""Security-focused tests: IP validation, paths, permissions and secret redaction."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from linuxredline.core import threatintel
from linuxredline.core.security import (
    SecurityError,
    ensure_private_directory,
    ensure_private_file,
    redact_secret,
    resolve_within,
    validate_ip,
)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("127.0.0.1", "127.0.0.1"),
        (" 10.20.30.40 ", "10.20.30.40"),
        ("::1", "::1"),
        ("2001:db8::1", "2001:db8::1"),
    ],
)
def test_validate_ip_accepts_valid_addresses(value: str, expected: str) -> None:
    assert validate_ip(value) == expected


@pytest.mark.parametrize(
    "value",
    ["", "   ", "999.1.1.1", "1.2.3.4/24", "example.com", "127.0.0.1;id", "127.0.0.1\n", "fe80::1%eth0"],
)
def test_validate_ip_rejects_unsafe_or_invalid_values(value: str) -> None:
    with pytest.raises(SecurityError):
        validate_ip(value)


def test_resolve_within_allows_relative_path() -> None:
    root = Path("/tmp/linuxredline-root")
    assert resolve_within(root, "evidence/package") == Path("/tmp/linuxredline-root/evidence/package")


@pytest.mark.parametrize("name", ["/etc/passwd", "../outside", "a/../../outside"])
def test_resolve_within_rejects_traversal(name: str) -> None:
    with pytest.raises(SecurityError):
        resolve_within("/tmp/linuxredline-root", name)


def test_resolve_within_rejects_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    (root / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(SecurityError):
        resolve_within(root, "link/secret.txt")


def test_private_permissions_are_enforced(tmp_path: Path) -> None:
    directory = ensure_private_directory(tmp_path / "private")
    assert directory.stat().st_mode & 0o777 == 0o700
    file = ensure_private_file(directory / "secret.txt")
    assert file.stat().st_mode & 0o777 == 0o600


def test_redact_secret() -> None:
    assert "super-secret" not in redact_secret("token=super-secret next=ok", "super-secret")
    assert redact_secret("nothing here", "super-secret") == "nothing here"


def test_threatintel_rejects_invalid_ip_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*args, **kwargs):
        raise AssertionError("HTTP must not be called for an invalid IP")

    monkeypatch.setattr(threatintel, "_get", unexpected)
    with pytest.raises(threatintel.IntelError):
        threatintel.virustotal_ip("example.com", "key")
    with pytest.raises(threatintel.IntelError):
        threatintel.abuseipdb_ip("127.0.0.1/24", "key")


def test_threatintel_encodes_ipv6_and_keeps_key_out_of_url(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, str] = {}

    def fake_get(url: str, headers: dict[str, str], timeout: float = 10.0, secret: str | None = None):
        seen["url"] = url
        seen["key"] = headers.get("x-apikey", "")
        return {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 1, "suspicious": 0, "harmless": 10, "undetected": 5},
                    "country": "BR",
                }
            }
        }

    monkeypatch.setattr(threatintel, "_get", fake_get)
    result = threatintel.virustotal_ip("2001:db8::1", "super-secret-key")
    assert "%3A" in seen["url"]
    assert "2001:db8::1" not in seen["url"]
    assert seen["key"] == "super-secret-key"
    assert result["ip"] == "2001:db8::1"
    assert result["malicious"] == 1