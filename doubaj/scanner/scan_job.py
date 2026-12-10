"""A scan job: enumerates files, scans each one with the real engine, reports real
progress, and supports pause / resume / cancel from another thread (the GUI)."""
from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from doubaj.core.models import FileResult, ScanProgress, ScanType, Verdict
from doubaj.scanner.clamav_engine import ClamAVBackend
from doubaj.scanner.targets import iter_files

log = logging.getLogger("doubaj.scanner")

ProgressCallback = Callable[[ScanProgress], None]
ResultCallback = Callable[[FileResult], None]


@dataclass
class ScanSummary:
    scan_type: ScanType
    targets: list[str]
    started_at: float
    finished_at: float | None = None
    state: str = "running"
    files_scanned: int = 0
    threats: list[FileResult] = field(default_factory=list)
    errors: list[FileResult] = field(default_factory=list)
    skipped: list[FileResult] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return (self.finished_at or time.monotonic()) - self.started_at


class ScanJob:
    def __init__(self, engine: ClamAVBackend, scan_type: ScanType, targets: list[Path],
                 *, exclusions: list[str] | None = None, max_file_size_mb: int = 200,
                 extra_detectors: list[Callable[[str], FileResult | None]] | None = None,
                 on_progress: ProgressCallback | None = None,
                 on_result: ResultCallback | None = None,
                 progress_interval: float = 0.2, count_first: bool = True):
        self.engine = engine
        self.scan_type = scan_type
        self.targets = targets
        self.exclusions = exclusions or []
        self.max_bytes = max_file_size_mb * 1024 * 1024
        self.extra_detectors = extra_detectors or []
        self.on_progress = on_progress
        self.on_result = on_result
        self.progress_interval = progress_interval
        self.count_first = count_first
        self._cancel = threading.Event()
        self._running = threading.Event()
        self._running.set()
        self._paused_time = 0.0
        self._state = "pending"
        self.summary = ScanSummary(scan_type, [str(t) for t in targets], time.monotonic())

    # -------------------------------------------------------------- control
    def pause(self) -> None:
        if self._state == "running":
            self._running.clear()
            self._state = "paused"

    def resume(self) -> None:
        if self._state == "paused":
            self._state = "running"
            self._running.set()

    def cancel(self) -> None:
        self._cancel.set()
        self._running.set()  # wake a paused job so it can exit cleanly

    @property
    def state(self) -> str:
        return self._state

    # -------------------------------------------------------------- run
    def _progress(self, total, current, force=False):
        now = time.monotonic()
        if not self.on_progress or (not force and now - self._last_emit < self.progress_interval):
            return
        self._last_emit = now
        s = self.summary
        self.on_progress(ScanProgress(
            total_files=total, files_done=s.files_scanned + len(s.errors) + len(s.skipped),
            threats_found=len(s.threats), errors=len(s.errors), skipped=len(s.skipped),
            current_file=current, elapsed_seconds=now - s.started_at - self._paused_time,
            state=self._state))

    def _scan_one(self, path: str) -> FileResult:
        try:
            size = os.path.getsize(path)
        except OSError as e:
            return FileResult(path, Verdict.ERROR, error=f"stat: {e.strerror or e}")
        if size > self.max_bytes:
            return FileResult(path, Verdict.SKIPPED, size=size,
                              error=f"> {self.max_bytes // (1024 * 1024)} Mo (limite de taille)")
        res = self.engine.scan_file(path)
        res.size = size
        if res.verdict == Verdict.CLEAN:
            for det in self.extra_detectors:     # e.g. YARA (phase 3)
                extra = det(path)
                if extra is not None and extra.is_threat:
                    extra.size = size
                    return extra
        return res

    def run(self) -> ScanSummary:
        s = self.summary
        self._state = "running"
        self._last_emit = 0.0
        errors_walk: list[FileResult] = []
        files = None

        def walk_err(p, e):
            errors_walk.append(FileResult(p, Verdict.ERROR, error=f"accès refusé: {getattr(e, 'strerror', e)}"))

        try:
            files = iter_files(self.targets, self.exclusions, on_error=walk_err)
            total = None
            if self.count_first:
                files = list(files)
                total = len(files)
            for path in files:
                if not self._running.is_set():
                    t0 = time.monotonic()
                    self._progress(total, path, force=True)
                    self._running.wait()
                    self._paused_time += time.monotonic() - t0
                if self._cancel.is_set():
                    break
                self._progress(total, path)
                try:
                    res = self._scan_one(path)
                except Exception as e:  # engine bug must not kill the whole scan
                    log.exception("scan failed for %s", path)
                    res = FileResult(path, Verdict.ERROR, error=str(e))
                if res.verdict in (Verdict.CLEAN, Verdict.INFECTED, Verdict.SUSPICIOUS):
                    s.files_scanned += 1
                if res.is_threat:
                    s.threats.append(res)
                elif res.verdict == Verdict.ERROR:
                    s.errors.append(res)
                elif res.verdict == Verdict.SKIPPED:
                    s.skipped.append(res)
                if self.on_result:
                    self.on_result(res)
            s.errors.extend(errors_walk)
            self._state = "cancelled" if self._cancel.is_set() else "finished"
        except Exception:
            log.exception("scan job failed")
            self._state = "failed"
        s.state = self._state
        s.finished_at = time.monotonic()
        self._progress(len(files) if isinstance(files, list) else None, None, force=True)
        return s
