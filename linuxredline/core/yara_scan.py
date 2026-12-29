"""YARA scanning over files and, optionally, running process executables."""

from __future__ import annotations

from .i18n import t

import os
import time
from pathlib import Path
from typing import Callable, Iterable, Sequence

import yara

from .errors import OperationCancelled
from .models import ScanSummary, Yaramatch

Progress = Callable[[str, int, int], None]


def _string_entries(match) -> tuple[list[int], list[tuple[int, str]]]:
    """Normalize matched strings from yara-python >= 4.3 and older tuple results."""
    strings: list[tuple[int, str]] = []
    for item in match.strings:
        if isinstance(item, (tuple, list)):
            strings.append((int(item[0]), str(item[1])))
        else:
            strings.extend((int(instance.offset), str(item.identifier)) for instance in item.instances)
    strings.sort()
    return [offset for offset, _ in strings], strings


class YaraScanner:
    def __init__(self, rules_dir: str | Path, timeout: int = 30) -> None:
        self.rules_dir = Path(rules_dir)
        self.timeout = max(1, int(timeout))
        self.rules: yara.Rules | None = None
        self.compile_errors: list[str] = []

    def compile(self) -> bool:
        rules_files = sorted(path for path in self.rules_dir.rglob("*.yar") if path.is_file()) if self.rules_dir.is_dir() else []
        if not rules_files:
            self.rules = None
            self.compile_errors = [t("No .yar rule found in {path}.", path=self.rules_dir)]
            return False
        sources: dict[str, str] = {}
        try:
            for path in rules_files:
                sources[str(path)] = path.read_text(encoding="utf-8", errors="replace")
            self.rules = yara.compile(sources=sources)
            self.compile_errors = []
            return True
        except (yara.Error, OSError) as exc:
            self.rules = None
            self.compile_errors = [str(exc)]
            return False

    def scan_paths(
        self,
        paths: Sequence[str],
        max_file_size: int = 64 * 1024 * 1024,
        max_files: int | None = None,
        cancel_event=None,
        progress: Progress | None = None,
    ) -> ScanSummary:
        started = time.monotonic()
        summary = ScanSummary()
        if self.rules is None and not self.compile():
            summary.errors.extend(self.compile_errors)
            summary.duration_seconds = time.monotonic() - started
            return summary
        rules = self.rules
        if rules is None:  # compile() above guarantees this
            raise RuntimeError("YARA rules are not compiled.")

        # Collect the target list first so the UI can show a real total.
        targets: list[Path] = []
        for raw_path in paths:
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled("YARA scan cancelled.")
            path = Path(raw_path)
            candidates: list[Path]
            if path.is_file():
                candidates = [path]
            elif path.is_dir():
                candidates = [entry for entry in path.rglob("*") if entry.is_file()]
            else:
                summary.errors.append(t("Path does not exist: {path}", path=raw_path))
                continue
            for candidate in candidates:
                if candidate.is_symlink() and candidate != path:
                    continue
                try:
                    stat = candidate.stat()
                except OSError as exc:
                    summary.errors.append(f"{candidate}: {exc}")
                    continue
                if stat.st_size > max_file_size:
                    summary.errors.append(t("Skipped (larger than {size} bytes): {path}", size=max_file_size, path=candidate))
                    continue
                targets.append(candidate)

        if max_files is not None:
            targets = targets[:max_files]
        total = len(targets)
        if progress:
            progress("scanning files", 0, total)

        scanned = 0
        for index, candidate in enumerate(targets, start=1):
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled("YARA scan cancelled.")
            scanned += 1
            if progress and (index % 25 == 0 or index == total):
                progress("scanning files", scanned, total)
            try:
                matches = rules.match(filepath=str(candidate), timeout=self.timeout)
            except yara.Error as exc:
                summary.errors.append(f"{candidate}: {exc}")
                continue
            except OSError as exc:
                summary.errors.append(f"{candidate}: {exc}")
                continue
            for match in matches:
                offsets, strings = _string_entries(match)
                summary.matches.append(
                    Yaramatch(
                        rule=match.rule,
                        namespace=match.namespace,
                        tags=list(match.tags),
                        meta=dict(match.meta),
                        file=str(candidate),
                        offsets=offsets,
                        strings=strings,
                    )
                )
        summary.files_scanned = scanned
        summary.duration_seconds = time.monotonic() - started
        return summary

    def scan_processes(
        self,
        pids: Iterable[int],
        max_file_size: int = 64 * 1024 * 1024,
        cancel_event=None,
        progress: Progress | None = None,
    ) -> ScanSummary:
        import psutil

        started = time.monotonic()
        summary = ScanSummary()
        if self.rules is None and not self.compile():
            summary.errors.extend(self.compile_errors)
            return summary
        rules = self.rules
        if rules is None:  # compile() above guarantees this
            raise RuntimeError("YARA rules are not compiled.")
        seen: set[str] = set()
        executables: list[str] = []
        for pid in pids:
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled("YARA scan cancelled.")
            try:
                exe = psutil.Process(pid).exe()
            except (psutil.Error, OSError):
                continue
            if not exe or exe in seen or not os.path.isfile(exe):
                continue
            seen.add(exe)
            executables.append(exe)

        total = len(executables)
        if progress:
            progress("scanning executables", 0, total)
        for index, exe in enumerate(executables, start=1):
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled("YARA scan cancelled.")
            try:
                if os.stat(exe).st_size > max_file_size:
                    summary.errors.append(t("Skipped (larger than {size} bytes): {path}", size=max_file_size, path=exe))
                    continue
                matches = rules.match(filepath=exe, timeout=self.timeout)
            except (yara.Error, OSError) as exc:
                summary.errors.append(f"{exe}: {exc}")
                continue
            summary.files_scanned += 1
            for match in matches:
                offsets, strings = _string_entries(match)
                summary.matches.append(
                    Yaramatch(
                        rule=match.rule,
                        namespace=match.namespace,
                        tags=list(match.tags),
                        meta=dict(match.meta),
                        file=exe,
                        offsets=offsets,
                        strings=strings,
                    )
                )
            if progress and (index % 25 == 0 or index == total):
                progress("scanning executables", index, total)
        summary.duration_seconds = time.monotonic() - started
        return summary