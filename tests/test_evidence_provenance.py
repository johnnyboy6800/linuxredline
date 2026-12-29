import csv
import hashlib
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import zipfile

from linuxredline.config import Config
from linuxredline.core.db import Database
from linuxredline.core.evidence import collect_package, verify_package
from linuxredline.core.export import export_evidence_package


def _prepare(tmp_path, db, analyst="Ana Analista"):
    case = db.create_investigation("Caso de assinatura")
    config = Config(tmp_path / "config.json")
    config.set("analyst", analyst)
    config.set("signing_key_path", str(tmp_path / "keys" / "signing.pem"))
    return case, config


def _stored(db):
    return db.list_evidence_packages()[0]


def test_manifest_has_unique_id_utc_analyst_and_signature(tmp_path, db):
    case, config = _prepare(tmp_path, db)
    first = collect_package(db, tmp_path / "evidence", case, config)
    second = collect_package(db, tmp_path / "evidence", case, config)
    assert first.collection_id != second.collection_id
    uuid.UUID(first.collection_id)  # raises when malformed

    manifest = json.loads((first.directory / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["collection_id"] == first.collection_id
    assert manifest["analyst"] == "Ana Analista"
    assert manifest["timezone"] == "UTC"
    assert manifest["investigation_public_id"] == db.get_investigation(case)["public_id"]
    collected = datetime.fromisoformat(manifest["collected_at_utc"])
    assert collected.utcoffset() == timedelta(0)
    assert manifest["collected_at"] == manifest["collected_at_utc"]
    assert manifest["signing"]["algorithm"] == "Ed25519"
    assert first.manifest_sha256 == hashlib.sha256(
        (first.directory / "manifest.json").read_bytes()
    ).hexdigest()

    row = db.find_evidence_package(first.directory)
    assert row is not None
    assert row["collection_id"] == first.collection_id
    assert row["analyst"] == "Ana Analista"
    assert row["manifest_sha256"] == first.manifest_sha256

    with (first.directory / "01_processes.csv").open(encoding="utf-8", newline="") as handle:
        header = next(csv.reader(handle))
    assert "created_utc" in header

    result = verify_package(first.directory, db.find_evidence_package(first.directory)["manifest_json"])
    assert result["ok"] and result["signature_ok"] is True
    assert result["collection_id"] == first.collection_id
    assert result["analyst"] == "Ana Analista"

    # Sem a cópia do banco, a assinatura ainda valida o pacote autônomo.
    standalone = verify_package(first.directory)
    assert standalone["ok"] is True and standalone["signature_ok"] is True


def test_tampered_artifact_or_manifest_fails_verification(tmp_path, db):
    case, config = _prepare(tmp_path, db)
    package = collect_package(db, tmp_path / "evidence", case, config)
    stored = _stored(db)["manifest_json"]

    (package.directory / "00_system.json").write_text('{"forged": true}', encoding="utf-8")
    result = verify_package(package.directory, stored)
    assert result["ok"] is False
    assert result["mismatched"] == ["00_system.json"]
    # A tampered artifact does not invalidate the manifest signature; it makes the
    # manifest's recorded hash disagree with the file, which is the detection.
    assert result["signature_ok"] is True

    manifest = json.loads((package.directory / "manifest.json").read_text(encoding="utf-8"))
    manifest["analyst"] = "Analista forjado"
    (package.directory / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    altered = verify_package(package.directory, stored)
    assert altered["ok"] is False
    assert altered["manifest_altered"] is True
    assert altered["signature_ok"] is False


def test_missing_signature_is_not_trusted(tmp_path, db):
    case, config = _prepare(tmp_path, db)
    package = collect_package(db, tmp_path / "evidence", case, config)
    (package.directory / "manifest.sig.json").unlink()
    result = verify_package(package.directory, _stored(db)["manifest_json"])
    assert result["ok"] is False
    assert result["signature_ok"] is None
    assert result["hash_ok"] is True
    assert result["authenticated"] is False
    assert result["legacy"] is True
    assert "Missing signature" in result["signature_error"]

    # Modo explícito para pacotes antigos sem assinatura: arquivos ainda conferem,
    # mas a resposta não pode ser lida como autenticação criptográfica.
    legacy = verify_package(package.directory, _stored(db)["manifest_json"], require_signature=False)
    assert legacy["ok"] is True
    assert legacy["signature_ok"] is None
    assert legacy["hash_ok"] is True
    assert legacy["authenticated"] is False
    assert legacy["legacy"] is True


def test_verification_history_records_success_and_failure(tmp_path, db):
    case, config = _prepare(tmp_path, db)
    package = collect_package(db, tmp_path / "evidence", case, config)
    stored = _stored(db)
    good = verify_package(package.directory, stored["manifest_json"])
    db.add_verification(
        evidence_id=stored["id"],
        collection_id=good["collection_id"],
        package_path=package.directory,
        verified_by="Verificador Teste",
        result=good,
    )

    (package.directory / "02_network.csv").write_text("forged\n", encoding="utf-8")
    bad = verify_package(package.directory, stored["manifest_json"])
    db.add_verification(
        evidence_id=stored["id"],
        collection_id=bad["collection_id"],
        package_path=package.directory,
        verified_by="Verificador Teste",
        result=bad,
    )

    history = db.list_verifications(collection_id=good["collection_id"])
    assert len(history) == 2
    assert [row["ok"] for row in history] == [0, 1]  # newest first
    assert all(row["verified_by"] == "Verificador Teste" for row in history)
    assert all(datetime.fromisoformat(row["verified_at_utc"]).utcoffset() == timedelta(0) for row in history)
    assert history[0]["mismatched_json"] == '["02_network.csv"]'
    assert history[0]["signature_ok"] == 1  # manifest signature intact; artifact mismatch detected
    assert history[1]["signature_ok"] == 1
    assert history[1]["files_checked"] == 6


def test_export_includes_signed_manifest_history_and_checksums(tmp_path, db):
    case, config = _prepare(tmp_path, db)
    package = collect_package(db, tmp_path / "evidence", case, config)
    stored = _stored(db)
    result = verify_package(package.directory, stored["manifest_json"])
    db.add_verification(
        evidence_id=stored["id"],
        collection_id=result["collection_id"],
        package_path=package.directory,
        verified_by="Auditor Teste",
        result=result,
    )

    output = tmp_path / "bundle.zip"
    summary = export_evidence_package(package.directory, output, db, "Exportador Teste")
    assert summary["collection_id"] == result["collection_id"]
    assert summary["verification_count"] == 1

    with zipfile.ZipFile(output) as archive:
        names = set(archive.namelist())
        prefix = result["collection_id"] + "/"
        assert f"{prefix}manifest.json" in names
        assert f"{prefix}manifest.sig.json" in names
        assert "_bundle/verification_history.json" in names
        assert "_bundle/verification_history.csv" in names
        assert "_bundle/export_manifest.json" in names
        assert "_bundle/SHA256SUMS.txt" in names

        export_manifest = json.loads(archive.read("_bundle/export_manifest.json"))
        assert export_manifest["source_collection"]["collection_id"] == result["collection_id"]
        assert export_manifest["source_collection"]["signature"]["signature_ok"] is True
        assert export_manifest["verification_history"]["count"] == 1
        for item in export_manifest["files"]:
            assert hashlib.sha256(archive.read(item["name"])).hexdigest() == item["sha256"]

        history = json.loads(archive.read("_bundle/verification_history.json"))
        assert history["count"] == 1
        assert history["verifications"][0]["verified_by"] == "Auditor Teste"

        sums = archive.read("_bundle/SHA256SUMS.txt").decode("utf-8").splitlines()
        assert len(sums) == len(export_manifest["files"]) + 1  # + export_manifest.json
        for line in sums:
            digest, name = line.split("  ", 1)
            assert hashlib.sha256(archive.read(name)).hexdigest() == digest

        extract = tmp_path / "extracted"
        archive.extractall(extract)
        # The original package, without the bundle metadata, must verify cleanly.
        assert verify_package(extract / result["collection_id"], stored["manifest_json"])["ok"] is True


def test_export_aborts_when_package_is_tampered(tmp_path, db):
    case, config = _prepare(tmp_path, db)
    package = collect_package(db, tmp_path / "evidence", case, config)
    (package.directory / "05_integrity.json").write_text('{"tampered": true}', encoding="utf-8")
    with pytest.raises(ValueError, match="Package failed verification"):
        export_evidence_package(package.directory, tmp_path / "bundle.zip", db)


def test_legacy_export_and_history_require_explicit_opt_in(tmp_path, db):
    case, config = _prepare(tmp_path, db)
    package = collect_package(db, tmp_path / "evidence", case, config)
    (package.directory / "manifest.sig.json").unlink()
    collection_id = package.collection_id

    legacy = verify_package(package.directory, _stored(db)["manifest_json"], require_signature=False)
    verification_id = db.add_verification(
        evidence_id=_stored(db)["id"],
        collection_id=collection_id,
        package_path=package.directory,
        verified_by="Ana",
        result=legacy,
    )
    row = db.list_verifications(collection_id=collection_id)[0]
    assert verification_id == row["id"]
    assert row["ok"] == 1 and row["hash_ok"] == 1 and row["legacy"] == 1
    assert row["signature_ok"] is None

    with pytest.raises(ValueError, match="Package failed verification"):
        export_evidence_package(package.directory, tmp_path / "denied.zip", db)

    exported = export_evidence_package(
        package.directory, tmp_path / "legacy.zip", db, allow_unsigned=True
    )
    assert exported["ok"] is True
    assert exported["authenticated"] is False
    assert exported["legacy"] is True
    with zipfile.ZipFile(exported["path"]) as archive:
        manifest = json.loads(archive.read("_bundle/export_manifest.json"))
        assert manifest["source_collection"]["integrity"]["authenticated"] is False
        assert manifest["source_collection"]["integrity"]["legacy"] is True


def test_legacy_database_migrates_and_backfills_identity(tmp_path):
    import sqlite3

    path = tmp_path / "legacy.db"
    manifest = {
        "collection_id": "11111111-2222-3333-4444-555555555555",
        "analyst": "Analista Legado",
        "collected_at_utc": "2026-01-01T00:00:00+00:00",
        "files": [],
    }
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE evidence_collections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER,
            name TEXT NOT NULL,
            path TEXT NOT NULL,
            created_at TEXT NOT NULL,
            file_count INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            manifest_json TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        "INSERT INTO investigations (name, description, created_at, updated_at) "
        "VALUES ('Caso legado', '', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')"
    )
    connection.execute(
        "INSERT INTO evidence_collections "
        "(investigation_id, name, path, created_at, file_count, total_bytes, manifest_json) "
        "VALUES (NULL, 'antigo', '/tmp/antigo', '2026-01-01T00:00:00+00:00', 0, 0, ?)",
        (json.dumps(manifest),),
    )
    connection.commit()
    connection.close()

    database = Database(path)
    try:
        case = database.list_investigations()[0]
        uuid.UUID(case["public_id"])
        row = database.list_evidence_packages()[0]
        assert row["collection_id"] == manifest["collection_id"]
        assert row["analyst"] == "Analista Legado"
        assert database.list_verifications(collection_id=manifest["collection_id"]) == []
    finally:
        database.close()