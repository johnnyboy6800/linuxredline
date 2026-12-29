"""File integrity baselines and verification using SHA-256.

Baselines are stored in SQLite.  Verification reads the current filesystem and
reports added, modified, missing and metadata-only changes.  Symlinks and
special files are skipped (and counted) to avoid following links outside the
selected scope.  Files that still exist but cannot be read (permission, size
limit) are reported as "unverified" instead of being mistaken for removals.
"""

from __future__ import annotations

from .i18n import t

import datetime
import fnmatch
import json
import os
import stat
from typing import Callable, Iterable

from .db import Database
from .errors import OperationCancelled
from .models import IntegrityChange, IntegrityRecord
from .processes import hash_file

Progress = Callable[[str, int, int], None]


def _excluded(path: str, exclusions: Iterable[str]) -> bool:
    for pattern in exclusions:
        if not pattern:
            continue
        if path == pattern or path.startswith(pattern.rstrip("/") + "/"):
            return True
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(os.path.basename(path), pattern):
            return True
    return False


def _iter_files(
    paths: Iterable[str],
    exclusions: Iterable[str],
    max_file_size: int,
    progress: Progress | None = None,
    cancel_event=None,
) -> tuple[list[tuple[str, os.stat_result]], list[str], set[str], int, int]:
    """Return (files, errors, unverifiable paths, skipped large, skipped symlinks)."""
    exclusions = list(exclusions)
    files: list[tuple[str, os.stat_result]] = []
    errors: list[str] = []
    unverifiable: set[str] = set()
    skipped_large = 0
    skipped_symlinks = 0
    seen: set[str] = set()

    def walk_error(exc: OSError) -> None:
        errors.append(f"{exc.filename}: {exc.strerror}")
        if exc.filename:
            unverifiable.add(exc.filename)

    def candidates(root: str):
        if not os.path.isdir(root):
            yield root
            return
        for dirpath, dirnames, filenames in os.walk(root, onerror=walk_error, followlinks=False):
            # Links to directories are pruned, as are excluded subtrees.
            dirnames[:] = sorted(
                name for name in dirnames
                if not os.path.islink(os.path.join(dirpath, name))
                and not _excluded(os.path.join(dirpath, name), exclusions)
            )
            for name in filenames:
                yield os.path.join(dirpath, name)

    for root in paths:
        if not os.path.lexists(root):
            errors.append(t("Path does not exist: {path}", path=root))
            continue
        for path in candidates(root):
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled("Integrity check cancelled.")
            if path in seen or _excluded(path, exclusions):
                continue
            seen.add(path)
            try:
                st = os.lstat(path)
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                unverifiable.add(path)
                continue
            if stat.S_ISLNK(st.st_mode):
                skipped_symlinks += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > max_file_size:
                skipped_large += 1
                unverifiable.add(path)
                continue
            files.append((path, st))
            if progress and len(files) % 50 == 0:
                progress("listing", len(files), 0)
    files.sort(key=lambda item: item[0])
    return files, errors, unverifiable, skipped_large, skipped_symlinks


def _record(path: str, st: os.stat_result) -> IntegrityRecord:
    return IntegrityRecord(
        path=path,
        sha256=hash_file(path, use_cache=False),  # an integrity check must read the bytes
        size=st.st_size,
        mtime=datetime.datetime.fromtimestamp(st.st_mtime).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
        mode=stat.S_IMODE(st.st_mode),
        uid=st.st_uid,
        gid=st.st_gid,
    )


def _hash_all(files, errors: list[str], unverifiable: set[str], phase: str, progress: Progress | None,
              cancel_event=None):
    records: dict[str, IntegrityRecord] = {}
    for index, (path, st) in enumerate(files, start=1):
        if cancel_event is not None and cancel_event.is_set():
            raise OperationCancelled("Integrity check cancelled.")
        try:
            records[path] = _record(path, st)
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            unverifiable.add(path)
        if progress and (index % 25 == 0 or index == len(files)):
            progress(phase, index, len(files))
    return records


def create_baseline(
    database: Database,
    name: str,
    paths: list[str],
    exclusions: list[str],
    max_file_size: int,
    progress: Progress | None = None,
    cancel_event=None,
) -> dict:
    name = name.strip() or f"baseline-{len(database.list_baselines()) + 1}"
    files, errors, unverifiable, skipped_large, skipped_symlinks = _iter_files(
        paths, exclusions, max_file_size, progress, cancel_event
    )
    records = _hash_all(files, errors, unverifiable, "hashing", progress, cancel_event)
    baseline_id = database.create_baseline(
        name, list(paths), list(exclusions), int(max_file_size), len(records)
    )
    database.add_entries(baseline_id, records.values())
    return {
        "baseline_id": baseline_id,
        "name": name,
        "file_count": len(records),
        "skipped_large": skipped_large,
        "skipped_symlinks": skipped_symlinks,
        "errors": errors,
    }


def verify_baseline(
    database: Database,
    baseline_id: int,
    progress: Progress | None = None,
    paths: list[str] | None = None,
    exclusions: list[str] | None = None,
    max_file_size: int | None = None,
    cancel_event=None,
) -> dict:
    baseline = database.get_baseline(baseline_id)
    if baseline is None:
        raise ValueError(t("Baseline {id} not found.", id=baseline_id))
    stored = {
        path: IntegrityRecord(**{key: row[key] for key in
                              ("path", "sha256", "size", "mtime", "mode", "uid", "gid")})
        for path, row in database.get_entries(baseline_id).items()
    }
    use_paths = paths or json.loads(baseline["paths_json"])
    use_exclusions = exclusions if exclusions is not None else json.loads(baseline["exclusions_json"])
    use_max = int(max_file_size if max_file_size is not None else baseline["max_file_size"])

    files, errors, unverifiable, skipped_large, skipped_symlinks = _iter_files(
        use_paths, use_exclusions, use_max, progress, cancel_event
    )
    current = _hash_all(files, errors, unverifiable, "verifying", progress, cancel_event)

    changes: list[IntegrityChange] = []
    unverified = 0
    for path in sorted(stored.keys() - current.keys()):
        if path in unverifiable or any(path.startswith(item.rstrip("/") + "/") for item in unverifiable):
            unverified += 1
            changes.append(IntegrityChange(path=path, status="unverified", old=stored[path]))
        else:
            changes.append(IntegrityChange(path=path, status="missing", old=stored[path]))
    for path in sorted(current.keys() - stored.keys()):
        changes.append(IntegrityChange(path=path, status="added", new=current[path]))
    unchanged = 0
    for path in sorted(stored.keys() & current.keys()):
        old, new = stored[path], current[path]
        if old.sha256 != new.sha256:
            changes.append(IntegrityChange(path=path, status="modified", old=old, new=new))
        elif (old.mode, old.uid, old.gid) != (new.mode, new.uid, new.gid):
            changes.append(IntegrityChange(path=path, status="metadata", old=old, new=new))
        else:
            unchanged += 1

    counts = {"modified": 0, "added": 0, "missing": 0, "metadata": 0, "unverified": 0}
    for change in changes:
        counts[change.status] += 1
    counts["unchanged"] = unchanged

    return {
        "baseline_id": baseline_id,
        "changes": changes,
        "counts": counts,
        "errors": errors,
        "skipped_large": skipped_large,
        "skipped_symlinks": skipped_symlinks,
    }


def snapshot_records(paths: list[str], exclusions: list[str], max_file_size: int) -> list[IntegrityRecord]:
    """Utility for tests/one-off scans without a database."""
    files = _iter_files(paths, exclusions, max_file_size)[0]
    return [_record(path, st) for path, st in files]
