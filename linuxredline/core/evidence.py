"""Read-only evidence collection with signed SHA-256 manifest verification.

Each collection gets a UUID (``collection_id``), an analyst identity, explicit
UTC timestamps and an Ed25519 signature over the exact bytes of ``manifest.json``.
The signature lives in ``manifest.sig.json``; the matching public key is embedded
in the manifest, so a package can be verified without access to this application.

Collection writes a timestamped directory (never modifies source data) and
records the manifest in SQLite.  The manifest covers every artifact except
itself and the signature file, which is standard for chain-of-custody manifests:
the signature commits to the manifest, and the manifest commits to the artifacts.
"""

from __future__ import annotations

from .i18n import t

import csv
import functools
import getpass
import hashlib
import json
import shutil
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import Config
from .. import __version__
from . import signing
from .db import Database
from .errors import OperationCancelled
from .hostinfo import collect as collect_host
from .integrity import Progress, verify_baseline
from .models import HostInfo
from .network import collect_connections
from .persistence import PersistenceScanner
from .processes import ProcessCollector, hash_file


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ensure_not_cancelled(cancel_event, message: str) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise OperationCancelled(message)


_LAST_COLLECTION_DIRECTORY: Path | None = None


def _cleanup_on_cancel(function):
    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        global _LAST_COLLECTION_DIRECTORY
        try:
            return function(*args, **kwargs)
        except OperationCancelled:
            if _LAST_COLLECTION_DIRECTORY is not None:
                shutil.rmtree(_LAST_COLLECTION_DIRECTORY, ignore_errors=True)
                _LAST_COLLECTION_DIRECTORY = None
            raise
    return wrapper


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def _write_csv(path: Path, header: list[str], rows: list[list[Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


def _host_payload(host: HostInfo) -> dict[str, Any]:
    return {
        "hostname": host.hostname,
        "distro": host.distro,
        "distro_version": host.distro_version,
        "kernel": host.kernel,
        "username": host.username,
        "uptime_seconds": host.uptime_seconds,
        "cpu_percent": host.cpu_percent,
        "memory_total": host.memory_total,
        "memory_available": host.memory_available,
        "memory_percent": host.memory_percent,
        "process_count": host.process_count,
        "connection_count": host.connection_count,
        "net_bytes_sent": host.net_bytes_sent,
        "net_bytes_received": host.net_bytes_received,
        "timestamp": host.timestamp.isoformat(),
        "disks": [
            {
                "device": disk.device,
                "mount": disk.mount,
                "total": disk.total,
                "used": disk.used,
                "free": disk.free,
                "percent": disk.percent,
            }
            for disk in host.disks
        ],
    }


@dataclass
class EvidencePackage:
    directory: Path
    name: str
    files: list[Path]
    manifest: dict[str, Any]
    collection_id: str = ""
    analyst: str = ""

    @property
    def total_bytes(self) -> int:
        return sum(int(item.get("size", 0)) for item in self.manifest.get("files", []))

    @property
    def file_count(self) -> int:
        return len(self.manifest.get("files", []))

    @property
    def manifest_sha256(self) -> str:
        return hashlib.sha256((self.directory / "manifest.json").read_bytes()).hexdigest()


@_cleanup_on_cancel
def collect_package(
    database: Database,
    output_root: str | Path,
    investigation_id: int | None = None,
    config: Config | None = None,
    analyst: str | None = None,
    cancel_event=None,
    progress: Progress | None = None,
) -> EvidencePackage:
    global _LAST_COLLECTION_DIRECTORY
    _LAST_COLLECTION_DIRECTORY = None
    steps = 8

    def report(label: str, index: int) -> None:
        if progress:
            progress(label, index, steps)

    config = config or Config()
    root = Path(output_root or config.get("evidence_dir"))
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    collection_id = str(uuid.uuid4())
    analyst = (analyst or config.get("analyst") or "").strip() or getpass.getuser()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    if investigation_id is not None:
        investigation = database.get_investigation(investigation_id)
        case = f"case-{investigation_id}-{investigation['name']}" if investigation else f"case-{investigation_id}"
    else:
        case = "host"
    safe_case = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in case)[:80]
    directory = root / f"{safe_case}-{stamp}-{collection_id[:8]}"
    suffix = 1
    while directory.exists():
        directory = root / f"{safe_case}-{stamp}-{collection_id[:8]}-{suffix}"
        suffix += 1
    directory.mkdir(mode=0o700)
    _LAST_COLLECTION_DIRECTORY = directory
    _ensure_not_cancelled(cancel_event, "Evidence collection cancelled.")

    investigation = database.get_investigation(investigation_id) if investigation_id else None
    host = collect_host()
    _write_json(directory / "00_system.json", _host_payload(host))
    _ensure_not_cancelled(cancel_event, "Evidence collection cancelled.")
    report("host", 1)

    processes = ProcessCollector().collect()
    _ensure_not_cancelled(cancel_event, "Evidence collection cancelled.")
    _write_csv(
        directory / "01_processes.csv",
        ["pid", "ppid", "name", "exe", "user", "cpu_percent", "memory_rss", "memory_percent",
         "status", "created_utc", "threads", "uid", "gid", "cmdline"],
        [
            [
                p.pid, p.ppid, p.name, p.exe, p.username, f"{p.cpu_percent:.2f}",
                p.memory_rss, f"{p.memory_percent:.2f}", p.status, p.created_utc,
                p.num_threads, p.uid, p.gid, p.cmdline,
            ]
            for p in processes
        ],
    )

    report("processes", 2)

    try:
        connections = collect_connections()
        network_error = None
    except RuntimeError as exc:  # keep the rest of the collection
        connections, network_error = [], str(exc)
    _ensure_not_cancelled(cancel_event, "Evidence collection cancelled.")
    _write_csv(
        directory / "02_network.csv",
        ["family", "protocol", "local", "remote", "state", "pid", "process", "uid", "external"],
        [
            [c.family, c.protocol, c.local_address, c.remote_address, c.status, c.pid or "",
             c.process_name, c.uid if c.uid is not None else "", "yes" if c.is_external else "no"]
            for c in connections
        ],
    )

    report("network", 3)

    persistence = PersistenceScanner().scan()
    _ensure_not_cancelled(cancel_event, "Evidence collection cancelled.")
    persistence_collected_at = _utc()
    _write_json(
        directory / "03_persistence.json",
        {
            "collected_at_utc": persistence_collected_at,
            "collected_at": persistence_collected_at,
            "finding_count": len(persistence),
            "findings": [
                {
                    "severity": f.severity,
                    "kind": f.kind,
                    "name": f.name,
                    "location": f.location,
                    "owner": f.owner,
                    "group": f.group,
                    "mode": f.mode_octal,
                    "mtime": f.mtime,
                    "details": f.details,
                    "indicators": f.indicators,
                    "enabled": f.enabled,
                    "line_number": f.line_number,
                }
                for f in persistence
            ],
        },
    )

    report("persistence", 4)

    alerts = database.list_alerts(investigation_id=investigation_id, limit=1000)
    notes = database.list_notes(investigation_id) if investigation_id else []
    findings_collected_at = _utc()
    _ensure_not_cancelled(cancel_event, "Evidence collection cancelled.")
    _write_json(
        directory / "04_findings.json",
        {
            "collected_at_utc": findings_collected_at,
            "collected_at": findings_collected_at,
            "investigation_id": investigation_id,
            "alert_count": len(alerts),
            "alerts": [
                {
                    "id": row["id"],
                    "category": row["category"],
                    "severity": row["severity"],
                    "title": row["title"],
                    "description": row["description"],
                    "source": row["source"],
                    "location": row["location"],
                    "process_pid": row["process_pid"],
                    "created_at": row["created_at"],
                    "last_seen": row["last_seen"],
                    "occurrences": row["occurrences"],
                }
                for row in alerts
            ],
            "notes": [
                {"id": row["id"], "created_at": row["created_at"], "body": row["body"]}
                for row in notes
            ],
        },
    )

    report("alerts and notes", 5)

    latest = database.list_baselines()
    integrity_summary: dict[str, Any] = {"available": False}
    if latest:
        baseline = latest[0]
        try:
            result = verify_baseline(database, int(baseline["id"]))
            integrity_summary = {
                "available": True,
                "baseline_id": int(baseline["id"]),
                "baseline_name": baseline["name"],
                "created_at": baseline["created_at"],
                "counts": result["counts"],
                "change_count": len(result["changes"]),
            }
        except Exception as exc:  # verification must not abort collection
            integrity_summary = {"available": False, "error": str(exc)}
    _write_json(directory / "05_integrity.json", integrity_summary)
    report("integrity", 6)

    try:
        artifact_paths = sorted(path for path in directory.iterdir() if path.is_file())
        files: list[dict[str, Any]] = []
        total_bytes = 0
        for path in artifact_paths:
            digest = hash_file(str(path), use_cache=False)
            total_bytes += path.stat().st_size
            files.append(
                {
                    "name": path.name,
                    "sha256": digest,
                    "size": path.stat().st_size,
                    "description": _description(path.name),
                }
            )
        _ensure_not_cancelled(cancel_event, "Evidence collection cancelled.")

        report("manifest", 7)
        private_key, public_pem, fingerprint = signing.load_or_create_signing_key(
            config.get("signing_key_path")
        )
        collected_at = _utc()
        manifest = {
            "schema_version": "2.0",
            "tool": "LinuxRedline",
            "version": __version__,
            "collection_id": collection_id,
            "collection_type": "live-read-only",
            "collected_at_utc": collected_at,
            "collected_at": collected_at,
            "timezone": "UTC",
            "analyst": analyst,
            "hostname": host.hostname,
            "username": host.username,
            "investigation_id": investigation_id,
            "investigation_public_id": investigation["public_id"] if investigation else None,
            "investigation_name": investigation["name"] if investigation else None,
            "signing": {
                "algorithm": signing.ALGORITHM,
                "key_id": fingerprint,
                "public_key_pem": public_pem,
            },
            "notes": [
                "Read-only collection from the local system; no source file was modified.",
                "Each collection has a unique UUID (collection_id) and is signed with Ed25519.",
                "The SHA-256 manifest covers all artifacts except manifest.json and manifest.sig.json.",
                "The signature covers the exact bytes of manifest.json; the public key is embedded in this manifest.",
                "The verification history stays in the database and is included in the ZIP export.",
                "Package integrity can be verified with 'linuxredline verify-evidence <dir>' or from the interface.",
            ],
            "files": files,
            "total_bytes": total_bytes,
        }
        if network_error:
            manifest["notes"].append(f"Network not collected: {network_error}")

        _ensure_not_cancelled(cancel_event, "Evidence collection cancelled.")
        manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
        manifest_path = directory / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        signature = signing.sign_manifest(manifest_bytes, private_key)
        signature["signed_at_utc"] = _utc()
        (directory / "manifest.sig.json").write_text(
            json.dumps(signature, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        database.add_evidence_package(
            investigation_id,
            directory.name,
            str(directory),
            len(files),
            total_bytes,
            manifest,
            collection_id=collection_id,
            analyst=analyst,
            manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        )
        report("saving record", 8)
    except OperationCancelled:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    _LAST_COLLECTION_DIRECTORY = None
    return EvidencePackage(
        directory,
        directory.name,
        sorted(path for path in directory.iterdir() if path.is_file()),
        manifest,
        collection_id=collection_id,
        analyst=analyst,
    )


def verify_package(
    directory: str | Path,
    expected_manifest: str | dict | None = None,
    require_signature: bool = True,
) -> dict[str, Any]:
    """Re-hash a package and check its Ed25519 signature.

    *expected_manifest* is the copy kept in the database (or a manifest JSON string).
    Without it, the signature still proves the artifacts match the manifest and that
    the manifest was signed by the key embedded in it, but the manifest cannot be
    compared with a previously registered copy.
    """
    root = Path(directory)
    manifest_path = root / "manifest.json"
    empty = {
        "ok": False,
        "missing": [],
        "mismatched": [],
        "extra": [],
        "manifest_altered": False,
        "manifest_sha256": None,
        "collection_id": None,
        "investigation_public_id": None,
        "analyst": None,
        "signature_ok": None,
        "signature_error": None,
        "hash_ok": False,
        "authenticated": False,
        "legacy": False,
        "verified": 0,
        "verified_at_utc": _utc(),
    }
    if not manifest_path.is_file():
        return {**empty, "error": t("manifest.json not found.")}
    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        items = [(str(i["name"]), str(i["sha256"]), int(i["size"])) for i in manifest["files"]]
        if isinstance(expected_manifest, str):
            expected_manifest = json.loads(expected_manifest)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        return {**empty, "error": t("Invalid manifest: {error}", error=exc)}

    missing: list[str] = []
    mismatched: list[str] = []
    for name, digest, size in items:
        path = root / name
        if Path(name).name != name or path.is_symlink():  # no escaping the package
            mismatched.append(name)
        elif not path.is_file():
            missing.append(name)
        elif hash_file(str(path), use_cache=False) != digest or path.stat().st_size != size:
            mismatched.append(name)
    listed = {name for name, _, _ in items} | {"manifest.json", "manifest.sig.json"}
    extra = sorted(path.name for path in root.iterdir() if path.name not in listed)
    altered = expected_manifest is not None and manifest != expected_manifest

    signature_ok: bool | None = None
    signature_error: str | None = None
    signature_path = root / "manifest.sig.json"
    legacy = not signature_path.is_file()
    if not signature_path.is_file():
        signature_ok = None
        signature_error = t("Missing signature (legacy package).")
    else:
        try:
            signature = json.loads(signature_path.read_text(encoding="utf-8"))
            public_pem = (manifest.get("signing") or {}).get("public_key_pem")
            if not public_pem:
                signature_ok = False
                signature_error = t("Manifest does not contain the signing public key.")
            else:
                signature_ok, signature_error = signing.verify_manifest_signature(
                    manifest_bytes, signature, public_pem
                )
        except (OSError, ValueError, TypeError) as exc:
            signature_ok = False
            signature_error = t("Unreadable signature: {error}", error=exc)

    hash_ok = not (missing or mismatched or extra or altered)
    if signature_ok is True:
        ok = hash_ok
    elif signature_ok is False:
        # An invalid signature is never accepted, even with the legacy opt-in.
        ok = False
    else:
        # No signature: hash integrity may pass only with explicit opt-in.
        ok = hash_ok if not require_signature else False

    return {
        **empty,
        "ok": ok,
        "hash_ok": hash_ok,
        "authenticated": signature_ok is True,
        "legacy": legacy,
        "missing": missing,
        "mismatched": mismatched,
        "extra": extra,
        "manifest_altered": altered,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "collection_id": manifest.get("collection_id"),
        "investigation_public_id": manifest.get("investigation_public_id"),
        "analyst": manifest.get("analyst"),
        "signature_ok": signature_ok,
        "signature_error": signature_error,
        "verified": len(items) - len(missing) - len(mismatched),
    }


def _description(name: str) -> str:
    return {
        "00_system.json": "System and resource snapshot",
        "01_processes.csv": "List of processes at collection time",
        "02_network.csv": "Active network connections",
        "03_persistence.json": "Persistence mechanisms found",
        "04_findings.json": "Alerts and notes from the investigation",
        "05_integrity.json": "Summary of the last integrity verification",
    }.get(name, "Collection artifact")