"""Export a complete, self-contained evidence bundle (ZIP).

The bundle contains every artifact, the signed manifest, its signature, the
verification history from the local database and an export manifest with a
SHA-256 for each file.  The original manifest remains the cryptographic anchor;
the export manifest only indexes the bundle.
"""

from __future__ import annotations

from .i18n import t

import csv
import hashlib
import json
import os
import tempfile
import zipfile
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any

from .db import Database
from .errors import OperationCancelled
from .evidence import verify_package


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _zip_info(name: str) -> zipfile.ZipInfo:
    # Fixed timestamps keep the bundle readable and independent of extraction time.
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    return info


def _history_records(database: Database | None, collection_id: str) -> list[dict[str, Any]]:
    if database is None:
        return []
    records: list[dict[str, Any]] = []
    for row in database.list_verifications(collection_id=collection_id):
        item = dict(row)
        for key in ("missing_json", "mismatched_json", "extra_json"):
            try:
                item[key] = json.loads(item[key])
            except (TypeError, ValueError):
                item[key] = []
        records.append(item)
    return records


def _history_json(collection_id: str, records: list[dict[str, Any]], database: Database | None) -> bytes:
    payload = {
        "collection_id": collection_id,
        "exported_at_utc": _utc(),
        "available": database is not None,
        "count": len(records),
        "note": (
            "Complete history of verifications recorded in the local database."
            if database is not None
            else "No database was provided in this export; verification history is not available."
        ),
        "verifications": records,
    }
    return (json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n").encode("utf-8")


def _history_csv(records: list[dict[str, Any]]) -> bytes:
    buffer = StringIO()
    header = [
        "verified_at_utc", "evidence_id", "collection_id", "verified_by", "ok",
        "files_checked", "missing", "mismatched", "extra", "manifest_altered",
        "manifest_sha256", "signature_ok", "hash_ok", "legacy", "error",
    ]
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    for item in records:
        writer.writerow([
            item.get("verified_at_utc", ""),
            item.get("evidence_id") or "",
            item.get("collection_id") or "",
            item.get("verified_by", ""),
            "yes" if item.get("ok") else "no",
            item.get("files_checked", 0),
            "; ".join(item.get("missing") or []),
            "; ".join(item.get("mismatched") or []),
            "; ".join(item.get("extra") or []),
            "yes" if item.get("manifest_altered") else "no",
            item.get("manifest_sha256") or "",
            "yes" if item.get("signature_ok") else ("no" if item.get("signature_ok") is not None else "unsigned"),
            item.get("hash_ok"),
            "yes" if item.get("legacy") else "no",
            item.get("error") or "",
        ])
    return buffer.getvalue().encode("utf-8")


def _readme(
    manifest: dict[str, Any],
    result: dict[str, Any],
    records: list[dict[str, Any]],
) -> str:
    last = records[0] if records else None
    lines = [
        "LINUXREDLINE — FULL EVIDENCE PACKAGE",
        "=" * 44,
        f"Collection (UUID): {manifest.get('collection_id', '-')}",
        f"Responsible analyst: {manifest.get('analyst', '-')}",
        f"Collected at (UTC): {manifest.get('collected_at_utc', '-')}",
        f"Host: {manifest.get('hostname', '-')}",
        f"Investigation: {manifest.get('investigation_name') or manifest.get('investigation_id') or '-'}",
        f"SHA-256 manifest: {result.get('manifest_sha256', '-')}",
        f"Signature: {result.get('signature_ok') and 'valid' or 'invalid/missing'} "
        f"(Ed25519, key_id {(manifest.get('signing') or {}).get('key_id', '-')})",
        f"Recorded verifications: {len(records)}"
        + (f"; latest: {last.get('verified_at_utc')} — {'valid' if last.get('ok') else 'FAILED'}" if last else ""),
        "",
        "Contents:",
        "- manifest.json / manifest.sig.json — signed SHA-256 manifest and its Ed25519 signature.",
        "- 00_system.json … 05_integrity.json — collection artifacts (all listed in the manifest).",
        "- _bundle/verification_history.json / .csv — this collection's verification history.",
        "- _bundle/export_manifest.json — bundle index with the SHA-256 of each file.",
        "- _bundle/SHA256SUMS.txt — quick integrity list (includes export_manifest.json).",
        "",
        "How to verify:",
        "  linuxredline verify-evidence <extracted_folder>/<collection_id>",
        "  or: python -c \"from linuxredline.core.evidence import verify_package; "
        "print(verify_package('<collection_id>'))\"",
        "",
        "Notes:",
        "- The collection is a read-only live snapshot, not a physical disk image.",
        "- The signature attests the manifest and, through it, the artifacts. It does not replace physical "
        "chain of custody or bundle access control.",
        "- Recorded verifications depend on the local source database; "
        "without it, history may appear empty.",
        "",
    ]
    return "\n".join(lines)


def _unique_path(path: Path) -> Path:
    if not path.exists():
        return path
    stem, suffix = path.with_suffix("").stem, path.suffix
    index = 1
    while True:
        candidate = path.with_name(f"{stem}-{index}{suffix}")
        if not candidate.exists():
            return candidate
        index += 1


def export_evidence_package(
    package_dir: str | Path,
    output_path: str | Path | None = None,
    database: Database | None = None,
    analyst: str | None = None,
    allow_unsigned: bool = False,
    cancel_event=None,
) -> dict[str, Any]:
    """Create a ZIP with the package, signature, verification history and export manifest."""
    root = Path(package_dir)
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(t("manifest.json not found in {path}", path=root))
    result = verify_package(root, require_signature=not allow_unsigned)
    if not result["ok"]:
        details = []
        if result.get("error"):
            details.append(str(result["error"]))
        if result.get("signature_error"):
            details.append(str(result["signature_error"]))
        for key, label in (("missing", "ausentes"), ("mismatched", "divergentes"), ("extra", "a mais")):
            if result.get(key):
                details.append(f"{label}: {', '.join(result[key])}")
        if result.get("manifest_altered"):
            details.append("manifest.json differs from the registered copy")
        raise ValueError(t("Package failed verification; export aborted:") + " " + "; ".join(details))

    manifest = json.loads(manifest_path.read_bytes())
    collection_id = str(manifest["collection_id"])
    names = [item["name"] for item in manifest.get("files", [])]
    names.append("manifest.json")
    if (root / "manifest.sig.json").is_file():
        names.append("manifest.sig.json")
    names = list(dict.fromkeys(names))
    missing_files = [name for name in names if not (root / name).is_file() or (root / name).is_symlink()]
    if missing_files:
        raise ValueError(t("Missing or invalid artifacts in package: {names}", names=", ".join(missing_files)))

    records = _history_records(database, collection_id)
    history_bytes = _history_json(collection_id, records, database)
    history_csv_bytes = _history_csv(records)
    readme = _readme(manifest, result, records).encode("utf-8")

    if output_path is None:
        output = root.parent / f"{root.name}.zip"
    else:
        output = Path(output_path).expanduser()
        if output.is_symlink():
            raise ValueError(t("The export path cannot be a symbolic link."))
        if output.resolve().is_relative_to(root.resolve()):
            raise ValueError(t("Choose an export file outside the collection directory."))
    output = _unique_path(output)
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    entries: list[tuple[str, int, str]] = []
    fd, temp_name = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".tmp", dir=output.parent)
    os.close(fd)
    temp = Path(temp_name)

    def _check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise OperationCancelled(t("Evidence export cancelled."))

    # Write to a private sibling first and atomically replace the destination, so
    # an interrupted export never leaves a partial/valid-looking ZIP behind.
    try:
        _check_cancel()
        with zipfile.ZipFile(temp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:

            def add_bytes(name: str, data: bytes) -> None:
                digest = _sha256(data)
                archive.writestr(_zip_info(name), data)
                entries.append((name, len(data), digest))

            def add_path(name: str, path: Path) -> None:
                digest = hashlib.sha256()
                size = 0
                with archive.open(_zip_info(name), "w") as destination:
                    with path.open("rb") as source:
                        while chunk := source.read(1024 * 1024):
                            digest.update(chunk)
                            destination.write(chunk)
                            size += len(chunk)
                entries.append((name, size, digest.hexdigest()))

            for name in names:
                _check_cancel()
                add_path(f"{collection_id}/{name}", root / name)
            add_bytes("_bundle/verification_history.json", history_bytes)
            add_bytes("_bundle/verification_history.csv", history_csv_bytes)
            add_bytes("_bundle/README.txt", readme)
            _check_cancel()

            export_manifest = {
                "bundle_type": "linuxredline-evidence-bundle",
                "bundle_version": "1.0",
                "exported_at_utc": _utc(),
                "exported_by": analyst or "desconhecido",
                "source_collection": {
                    "collection_id": collection_id,
                    "name": manifest.get("name") or manifest.get("investigation_name"),
                    "analyst": manifest.get("analyst"),
                    "collected_at_utc": manifest.get("collected_at_utc"),
                    "hostname": manifest.get("hostname"),
                    "investigation_id": manifest.get("investigation_id"),
                    "investigation_public_id": manifest.get("investigation_public_id"),
                    "manifest_sha256": result.get("manifest_sha256"),
                    "integrity": {
                        "hash_ok": result.get("hash_ok"),
                        "authenticated": result.get("authenticated"),
                        "legacy": result.get("legacy"),
                    },
                    "signature": {
                        "algorithm": (manifest.get("signing") or {}).get("algorithm"),
                        "key_id": (manifest.get("signing") or {}).get("key_id"),
                        "signature_ok": result.get("signature_ok"),
                    },
                },
                "verification_history": {
                    "count": len(records),
                    "last_verified_at_utc": records[0].get("verified_at_utc") if records else None,
                    "last_ok": bool(records[0].get("ok")) if records else None,
                },
                "files": [
                    {"name": name, "sha256": digest, "size": size} for name, size, digest in entries
                ],
                "total_bytes": sum(size for _, size, _ in entries),
            }
            export_bytes = (json.dumps(export_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            _check_cancel()
            add_bytes("_bundle/export_manifest.json", export_bytes)

            sums_lines = [f"{digest}  {name}" for name, _, digest in entries]
            sums = ("\n".join(sums_lines) + "\n").encode("utf-8")
            add_bytes("_bundle/SHA256SUMS.txt", sums)

        with zipfile.ZipFile(temp) as archive:
            if archive.testzip() is not None:
                raise RuntimeError(t("Could not read the generated bundle: {path}", path=temp))
            if len(archive.namelist()) != len(entries):
                raise RuntimeError(t("The generated bundle is inconsistent."))
        os.chmod(temp, 0o600)
        os.replace(temp, output)
    except Exception:
        temp.unlink(missing_ok=True)
        raise

    return {
        "path": str(output),
        "collection_id": collection_id,
        "file_count": len(entries),
        "total_bytes": sum(size for _, size, _ in entries),
        "verification_count": len(records),
        "manifest_sha256": result.get("manifest_sha256"),
        "hash_ok": result.get("hash_ok"),
        "authenticated": result.get("authenticated"),
        "legacy": result.get("legacy"),
        "ok": result.get("ok"),
    }