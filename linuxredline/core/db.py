"""SQLite persistence for investigations, alerts, metrics and evidence metadata.

One connection is shared by the GUI and background workers and guarded by a
re-entrant lock.  WAL mode improves concurrent reads while the application is
actively collecting data.
"""

from __future__ import annotations

from .i18n import t

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import IntegrityRecord

SEVERITIES = ("critical", "high", "medium", "low", "info")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    public_id TEXT UNIQUE,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key TEXT NOT NULL UNIQUE,
    investigation_id INTEGER REFERENCES investigations(id) ON DELETE SET NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    source TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    process_pid INTEGER,
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_investigation ON alerts(investigation_id);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen);

CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    hostname TEXT,
    cpu_percent REAL,
    memory_percent REAL,
    disk_percent REAL,
    net_up INTEGER,
    net_down INTEGER,
    alert_count INTEGER
);
CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(ts);

CREATE TABLE IF NOT EXISTS monitor_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    message TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_monitor_ts ON monitor_events(ts);

CREATE TABLE IF NOT EXISTS baseline_sets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    paths_json TEXT NOT NULL,
    exclusions_json TEXT NOT NULL,
    max_file_size INTEGER NOT NULL,
    file_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS file_entries (
    baseline_id INTEGER NOT NULL REFERENCES baseline_sets(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime TEXT NOT NULL,
    mode INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    gid INTEGER NOT NULL,
    PRIMARY KEY (baseline_id, path)
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    investigation_id INTEGER REFERENCES investigations(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_notifications_category ON notifications(category);
CREATE INDEX IF NOT EXISTS idx_notifications_last_seen ON notifications(last_seen);

CREATE TABLE IF NOT EXISTS evidence_collections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collection_id TEXT,
    investigation_id INTEGER REFERENCES investigations(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    analyst TEXT,
    manifest_sha256 TEXT,
    file_count INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    manifest_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER REFERENCES evidence_collections(id) ON DELETE SET NULL,
    collection_id TEXT,
    package_path TEXT NOT NULL,
    verified_at_utc TEXT NOT NULL,
    verified_by TEXT NOT NULL,
    ok INTEGER NOT NULL,
    files_checked INTEGER NOT NULL,
    missing_json TEXT NOT NULL DEFAULT '[]',
    mismatched_json TEXT NOT NULL DEFAULT '[]',
    extra_json TEXT NOT NULL DEFAULT '[]',
    manifest_altered INTEGER NOT NULL DEFAULT 0,
    manifest_sha256 TEXT,
    signature_ok INTEGER,
    hash_ok INTEGER,
    legacy INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ev_verifications_collection ON evidence_verifications(collection_id);
CREATE INDEX IF NOT EXISTS idx_ev_verifications_time ON evidence_verifications(verified_at_utc);
"""


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        try:
            self._conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.DatabaseError:
            pass
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._migrate_evidence_schema()
            self._migrate_investigation_public_ids()
            self._migrate_verification_columns()
            self._conn.commit()

    def _migrate_evidence_schema(self) -> None:
        """Add collection identity/analyst columns to databases created by older versions."""
        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(evidence_collections)")}
        additions = {"collection_id": "TEXT", "analyst": "TEXT", "manifest_sha256": "TEXT"}
        for name, declaration in additions.items():
            if name not in columns:
                self._conn.execute(f"ALTER TABLE evidence_collections ADD COLUMN {name} {declaration}")
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_evidence_collection_id "
            "ON evidence_collections(collection_id)"
        )
        rows = self._conn.execute(
            "SELECT id, manifest_json, collection_id, analyst FROM evidence_collections "
            "WHERE collection_id IS NULL OR analyst IS NULL"
        ).fetchall()
        for row in rows:
            try:
                manifest = json.loads(row["manifest_json"])
            except (TypeError, ValueError):
                manifest = {}
            collection_id = row["collection_id"] or manifest.get("collection_id")
            analyst = row["analyst"] or manifest.get("analyst")
            if collection_id:
                self._conn.execute(
                    "UPDATE evidence_collections SET collection_id = ? WHERE id = ?",
                    (collection_id, row["id"]),
                )
            if analyst:
                self._conn.execute(
                    "UPDATE evidence_collections SET analyst = ? WHERE id = ?",
                    (analyst, row["id"]),
                )

    def _migrate_investigation_public_ids(self) -> None:
        """Give existing investigations a stable external UUID."""

        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(investigations)")}
        if "public_id" not in columns:
            self._conn.execute("ALTER TABLE investigations ADD COLUMN public_id TEXT")
        rows = self._conn.execute(
            "SELECT id, public_id FROM investigations WHERE public_id IS NULL"
        ).fetchall()
        for row in rows:
            self._conn.execute(
                "UPDATE investigations SET public_id = ? WHERE id = ?",
                (str(uuid.uuid4()), row["id"]),
            )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_investigations_public_id "
            "ON investigations(public_id)"
        )

    def _migrate_verification_columns(self) -> None:
        """Record hash integrity and legacy/unsigned status separately from trust."""

        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(evidence_verifications)")}
        additions = {"hash_ok": "INTEGER", "legacy": "INTEGER NOT NULL DEFAULT 0"}
        for name, declaration in additions.items():
            if name not in columns:
                self._conn.execute(f"ALTER TABLE evidence_verifications ADD COLUMN {name} {declaration}")
        self._conn.execute(
            "UPDATE evidence_verifications SET hash_ok = CASE WHEN ok = 1 THEN 1 ELSE 0 END "
            "WHERE hash_ok IS NULL"
        )
        self._conn.execute(
            "UPDATE evidence_verifications SET legacy = 1 "
            "WHERE legacy = 0 AND signature_ok IS NULL"
        )

    # ---------- investigations ----------
    def create_investigation(self, name: str, description: str = "") -> int:
        name = name.strip()
        if not name:
            raise ValueError(t("Investigation name is required."))
        now = _now()
        public_id = str(uuid.uuid4())
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO investigations (public_id, name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (public_id, name, description.strip(), now, now),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def list_investigations(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM investigations ORDER BY updated_at DESC, id DESC"
            ).fetchall()

    def get_investigation(self, investigation_id: int) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM investigations WHERE id = ?", (investigation_id,)
            ).fetchone()

    def touch_investigation(self, investigation_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE investigations SET updated_at = ? WHERE id = ?",
                (_now(), investigation_id),
            )
            self._conn.commit()

    def delete_investigation(self, investigation_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
            self._conn.commit()

    # ---------- notes ----------
    def add_note(self, investigation_id: int, body: str) -> int:
        body = body.strip()
        if not body:
            raise ValueError(t("Note cannot be empty."))
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO notes (investigation_id, body, created_at) VALUES (?, ?, ?)",
                (investigation_id, body, _now()),
            )
            self._conn.execute(
                "UPDATE investigations SET updated_at = ? WHERE id = ?",
                (_now(), investigation_id),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def list_notes(self, investigation_id: int) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM notes WHERE investigation_id = ? ORDER BY created_at ASC, id ASC",
                (investigation_id,),
            ).fetchall()

    # ---------- alerts ----------
    def record_alert(
        self,
        category: str,
        severity: str,
        title: str,
        description: str,
        source: str,
        location: str = "",
        process_pid: int | None = None,
        investigation_id: int | None = None,
        dedupe_key: str | None = None,
        data: dict | None = None,
    ) -> int:
        if severity not in SEVERITIES:
            raise ValueError(t("Invalid severity: {severity}", severity=severity))
        key = dedupe_key or f"adhoc-{uuid.uuid4().hex}"
        now = _now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO alerts (
                    dedupe_key, investigation_id, category, severity, title, description,
                    source, location, process_pid, created_at, last_seen, occurrences, data_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(dedupe_key) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    occurrences = alerts.occurrences + 1,
                    description = excluded.description,
                    data_json = excluded.data_json
                """,
                (
                    key,
                    investigation_id,
                    category,
                    severity,
                    title,
                    description,
                    source,
                    location,
                    process_pid,
                    now,
                    now,
                    _json(data or {}),
                ),
            )
            self._conn.commit()
            # lastrowid is unreliable when the UPSERT takes the UPDATE branch.
            row = self._conn.execute("SELECT id FROM alerts WHERE dedupe_key = ?", (key,)).fetchone()
            return int(row["id"])

    def get_alert(self, alert_id: int) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()

    def delete_alert(self, alert_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))
            self._conn.commit()

    def delete_note(self, note_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM notes WHERE id = ?", (note_id,))
            self._conn.commit()

    def assign_alert(self, alert_id: int, investigation_id: int | None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE alerts SET investigation_id = ? WHERE id = ?",
                (investigation_id, alert_id),
            )
            self._conn.commit()

    def list_alerts(
        self,
        investigation_id: int | None = None,
        limit: int = 200,
        severity: str | None = None,
        unassigned_only: bool = False,
    ) -> list[sqlite3.Row]:
        clauses: list[str] = []
        params: list[Any] = []
        if unassigned_only:
            clauses.append("investigation_id IS NULL")
        elif investigation_id is not None:
            clauses.append("investigation_id = ?")
            params.append(investigation_id)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, limit))
        with self._lock:
            return self._conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY last_seen DESC, id DESC LIMIT ?",
                params,
            ).fetchall()

    def unassigned_alerts(self, limit: int = 200) -> list[sqlite3.Row]:
        return self.list_alerts(limit=limit, unassigned_only=True)

    def alert_counts(self) -> dict[str, int]:
        counts = {severity: 0 for severity in SEVERITIES}
        with self._lock:
            rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS total FROM alerts GROUP BY severity"
            ).fetchall()
        for row in rows:
            counts[row["severity"]] = int(row["total"])
        return counts

    def alert_total(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])

    # ---------- metrics ----------
    def record_metric(
        self,
        hostname: str,
        cpu_percent: float,
        memory_percent: float,
        disk_percent: float,
        net_up: int,
        net_down: int,
        alert_count: int,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO metrics (ts, hostname, cpu_percent, memory_percent, disk_percent, "
                "net_up, net_down, alert_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _now(),
                    hostname,
                    float(cpu_percent),
                    float(memory_percent),
                    float(disk_percent),
                    int(net_up),
                    int(net_down),
                    int(alert_count),
                ),
            )
            # Keep the history bounded: the dashboard records continuously.
            self._conn.execute("DELETE FROM metrics WHERE id <= (SELECT MAX(id) FROM metrics) - 20000")
            self._conn.commit()

    def list_metrics(self, limit: int = 240) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM metrics ORDER BY id DESC LIMIT ?", (max(2, int(limit)),)
            ).fetchall()

    # ---------- monitor events ----------
    def add_monitor_event(
        self,
        event_type: str,
        severity: str,
        message: str,
        pid: int | None = None,
        process_name: str = "",
        data: dict | None = None,
    ) -> int:
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO monitor_events (ts, event_type, severity, pid, process_name, message, data_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (_now(), event_type, severity, pid, process_name, message, _json(data or {})),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def list_monitor_events(self, limit: int = 500, event_type: str | None = None) -> list[sqlite3.Row]:
        clause = "WHERE event_type = ?" if event_type else ""
        params: list[Any] = [event_type] if event_type else []
        params.append(max(1, limit))
        with self._lock:
            return self._conn.execute(
                f"SELECT * FROM monitor_events {clause} ORDER BY id DESC LIMIT ?", params
            ).fetchall()

    # ---------- notifications ----------
    def find_recent_notification(self, dedupe_key: str, within_seconds: int) -> sqlite3.Row | None:
        row = self._conn.execute(
            "SELECT * FROM notifications WHERE dedupe_key = ? ORDER BY id DESC LIMIT 1",
            (dedupe_key,),
        ).fetchone()
        if row is None:
            return None
        try:
            last = datetime.fromisoformat(row["last_seen"])
        except ValueError:
            return None
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if (datetime.now(timezone.utc) - last).total_seconds() <= max(0, int(within_seconds)):
            return row
        return None

    def create_notification(
        self,
        dedupe_key: str,
        category: str,
        severity: str,
        title: str,
        body: str = "",
        investigation_id: int | None = None,
    ) -> int:
        now = _now()
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO notifications "
                "(dedupe_key, category, severity, title, body, created_at, last_seen, occurrences, investigation_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (dedupe_key, category, severity, title, body, now, now, investigation_id),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def update_notification(self, notification_id: int, occurrences: int | None = None,
                            last_seen: str | None = None) -> None:
        assignments, params = [], []
        if occurrences is not None:
            assignments.append("occurrences = ?")
            params.append(int(occurrences))
        if last_seen is not None:
            assignments.append("last_seen = ?")
            params.append(last_seen)
        if not assignments:
            return
        params.append(notification_id)
        with self._lock:
            self._conn.execute(f"UPDATE notifications SET {', '.join(assignments)} WHERE id = ?", params)
            self._conn.commit()

    def list_notifications(self, limit: int = 100) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM notifications ORDER BY last_seen DESC, id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()

    def clear_notifications(self) -> int:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM notifications")
            self._conn.commit()
            return int(cursor.rowcount)

    # ---------- baselines ----------
    def create_baseline(
        self,
        name: str,
        paths: list[str],
        exclusions: list[str],
        max_file_size: int,
        file_count: int,
    ) -> int:
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO baseline_sets (name, created_at, paths_json, exclusions_json, "
                "max_file_size, file_count) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    name,
                    _now(),
                    _json(paths),
                    _json(exclusions),
                    int(max_file_size),
                    int(file_count),
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def list_baselines(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM baseline_sets ORDER BY created_at DESC, id DESC"
            ).fetchall()

    def get_baseline(self, baseline_id: int) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM baseline_sets WHERE id = ?", (baseline_id,)
            ).fetchone()

    def get_entries(self, baseline_id: int) -> dict[str, sqlite3.Row]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM file_entries WHERE baseline_id = ?", (baseline_id,)
            ).fetchall()
        return {row["path"]: row for row in rows}

    def add_entries(self, baseline_id: int, entries: Iterable[IntegrityRecord]) -> int:
        rows = [
            (baseline_id, e.path, e.sha256, e.size, e.mtime, e.mode, e.uid, e.gid)
            for e in entries
        ]
        if not rows:
            return 0
        with self._lock:
            self._conn.executemany(
                "INSERT OR REPLACE INTO file_entries "
                "(baseline_id, path, sha256, size, mtime, mode, uid, gid) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            self._conn.commit()
            return len(rows)

    def delete_baseline(self, baseline_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM baseline_sets WHERE id = ?", (baseline_id,))
            self._conn.commit()

    # ---------- evidence metadata ----------
    def add_evidence_package(
        self,
        investigation_id: int | None,
        name: str,
        path: str,
        file_count: int,
        total_bytes: int,
        manifest: dict,
        *,
        collection_id: str | None = None,
        analyst: str | None = None,
        manifest_sha256: str | None = None,
    ) -> int:
        collection_id = collection_id or manifest.get("collection_id")
        analyst = analyst or manifest.get("analyst")
        if manifest_sha256 is None:
            manifest_sha256 = hashlib.sha256(_json(manifest).encode("utf-8")).hexdigest()
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO evidence_collections "
                "(collection_id, investigation_id, name, path, created_at, analyst, "
                "manifest_sha256, file_count, total_bytes, manifest_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    collection_id,
                    investigation_id,
                    name,
                    path,
                    _now(),
                    analyst,
                    manifest_sha256,
                    int(file_count),
                    int(total_bytes),
                    _json(manifest),
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def list_evidence_packages(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM evidence_collections ORDER BY created_at DESC, id DESC"
            ).fetchall()

    def find_evidence_package(self, path: str | Path) -> sqlite3.Row | None:
        """Find a registered package by its directory (resolved path)."""
        resolved = Path(path).resolve()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM evidence_collections ORDER BY id DESC"
            ).fetchall()
        for row in rows:
            try:
                if Path(row["path"]).resolve() == resolved:
                    return row
            except OSError:
                continue
        return None

    def add_verification(
        self,
        *,
        evidence_id: int | None,
        collection_id: str | None,
        package_path: str | Path,
        verified_by: str,
        result: dict,
    ) -> int:
        """Record one verification attempt (including failures) in the history."""
        signature_ok = result.get("signature_ok")
        signature_value = None if signature_ok is None else (1 if signature_ok else 0)
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO evidence_verifications "
                "(evidence_id, collection_id, package_path, verified_at_utc, verified_by, "
                "ok, files_checked, missing_json, mismatched_json, extra_json, "
                "manifest_altered, manifest_sha256, signature_ok, hash_ok, legacy, error) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    evidence_id,
                    collection_id,
                    str(package_path),
                    result.get("verified_at_utc") or _now(),
                    verified_by,
                    1 if result.get("ok") else 0,
                    int(result.get("verified") or 0),
                    _json(result.get("missing") or []),
                    _json(result.get("mismatched") or []),
                    _json(result.get("extra") or []),
                    1 if result.get("manifest_altered") else 0,
                    result.get("manifest_sha256"),
                    signature_value,
                    None if result.get("hash_ok") is None else (1 if result.get("hash_ok") else 0),
                    1 if result.get("legacy") else 0,
                    result.get("error") or result.get("signature_error") or "",
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def list_verifications(
        self, collection_id: str | None = None, limit: int = 500
    ) -> list[sqlite3.Row]:
        clause, params = "", []
        if collection_id is not None:
            clause = "WHERE collection_id = ?"
            params.append(collection_id)
        params.append(max(1, int(limit)))
        with self._lock:
            return self._conn.execute(
                f"SELECT * FROM evidence_verifications {clause} "
                "ORDER BY verified_at_utc DESC, id DESC LIMIT ?",
                params,
            ).fetchall()

    def close(self) -> None:
        with self._lock:
            self._conn.close()