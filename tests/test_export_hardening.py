"""Export hardening: atomic output, private permissions and symlink rejection."""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from linuxredline.config import Config
from linuxredline.core.db import Database
from linuxredline.core.errors import OperationCancelled
from linuxredline.core.evidence import collect_package
from linuxredline.core.export import export_evidence_package


def _package(tmp_path: Path, db: Database):
    case = db.create_investigation("Caso de exportação")
    config = Config(tmp_path / "config.json")
    config.set("analyst", "Ana")
    config.set("signing_key_path", str(tmp_path / "keys" / "signing.pem"))
    return collect_package(db, tmp_path / "evidence", case, config)


def test_export_is_private_and_leaves_no_temporary_file(tmp_path, db) -> None:
    package = _package(tmp_path, db)
    output = tmp_path / "bundle.zip"
    result = export_evidence_package(package.directory, output, db)
    assert Path(result["path"]).stat().st_mode & 0o777 == 0o600
    assert not list(tmp_path.glob("*.tmp"))
    assert not list(tmp_path.glob(".*.tmp"))


def test_export_rejects_symlink_output(tmp_path, db) -> None:
    package = _package(tmp_path, db)
    target = tmp_path / "target.zip"
    target.write_text("keep", encoding="utf-8")
    link = tmp_path / "link.zip"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symbolic link"):
        export_evidence_package(package.directory, link, db)
    assert target.read_text(encoding="utf-8") == "keep"


def test_export_cancel_leaves_no_output(tmp_path, db) -> None:
    package = _package(tmp_path, db)
    output = tmp_path / "cancelled.zip"
    event = threading.Event()
    event.set()
    with pytest.raises(OperationCancelled):
        export_evidence_package(package.directory, output, db, cancel_event=event)
    assert not output.exists()
    assert not list(tmp_path.glob("*.tmp"))
    assert not list(tmp_path.glob(".*.tmp"))