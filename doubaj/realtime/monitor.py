"""Real-time (on-access, user-mode) file protection.

Uses `watchdog`, which on Windows relies on ReadDirectoryChangesW (the documented
Windows API for directory change notifications). For every created / modified /
renamed file in the watched folders:

  1. the path is queued (duplicates merged) and we wait until the file stops changing
     (a download still being written is not scanned half-way);
  2. the real engine scans it (ClamAV, then YARA if ClamAV says clean);
  3. on a threat, `on_alert` is called (GUI shows a notification);
  4. the file is quarantined automatically ONLY if the policy allows it AND the
     detection is a confirmed signature (Verdict.INFECTED) AND it is not a system file.
     YARA-only (suspicious) results are never auto-quarantined.

LIMITATION: this happens *after* the file is written. It does not block execution
beforehand; that would need a signed kernel minifilter driver (not developed).
"""
from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from doubaj.core.models import FileResult, Verdict
from doubaj.quarantine.vault import QuarantineError, QuarantineVault, is_system_path
from doubaj.scanner.targets import is_excluded

log = logging.getLogger("doubaj.realtime")

# browsers/download managers write here first, then rename to the final name
PARTIAL_SUFFIXES = (".crdownload", ".part", ".partial", ".download", ".opdownload", ".!ut", ".tmp")


@dataclass
class RealtimePolicy:
    auto_quarantine: bool = False        # default: alert only, the user decides
    settle_seconds: float = 1.0          # file must be unchanged this long before scanning
    max_file_size_mb: int = 200
    exclusions: list[str] = field(default_factory=list)


@dataclass
class RealtimeEvent:
    result: FileResult
    action: str                          # "alert" | "quarantined" | "quarantine_failed"
    detail: str = ""
    quarantine_id: str | None = None


@dataclass
class RealtimeStats:
    events: int = 0
    scanned: int = 0
    threats: int = 0
    quarantined: int = 0
    errors: int = 0


class _Handler(FileSystemEventHandler):
    def __init__(self, monitor: "RealtimeMonitor"):
        self.m = monitor

    def on_created(self, event: FileSystemEvent):
        if not event.is_directory:
            self.m.submit(event.src_path)

    def on_modified(self, event: FileSystemEvent):
        if not event.is_directory:
            self.m.submit(event.src_path)

    def on_moved(self, event: FileSystemEvent):
        if not event.is_directory:
            self.m.submit(event.dest_path)


class RealtimeMonitor:
    def __init__(self, engine, folders: list[Path], *, vault: QuarantineVault | None = None,
                 policy: RealtimePolicy | None = None,
                 extra_detectors: list[Callable[[str], FileResult]] | None = None,
                 on_alert: Callable[[RealtimeEvent], None] | None = None,
                 on_scanned: Callable[[FileResult], None] | None = None,
                 ignore_dirs: list[Path] | None = None):
        self.engine = engine
        self.folders = [Path(f) for f in folders]
        self.vault = vault
        self.policy = policy or RealtimePolicy()
        self.extra_detectors = extra_detectors or []
        self.on_alert = on_alert
        self.on_scanned = on_scanned
        ignore = list(ignore_dirs or [])
        if vault is not None:
            ignore.append(vault.dir)
        self._ignore = [os.path.normcase(os.path.abspath(p)) for p in ignore]
        self.stats = RealtimeStats()
        self._pending: dict[str, float] = {}      # path -> time of last event
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._observer: Observer | None = None
        self._worker: threading.Thread | None = None

    # ---------------------------------------------------------------- lifecycle
    @property
    def running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        obs = Observer()
        handler = _Handler(self)
        watched = 0
        for f in self.folders:
            if f.is_dir():
                obs.schedule(handler, str(f), recursive=True)
                watched += 1
            else:
                log.warning("dossier non surveillé (introuvable): %s", f)
        if not watched:
            raise RuntimeError("aucun dossier valide à surveiller")
        obs.daemon = True
        obs.start()
        self._observer = obs
        self._worker = threading.Thread(target=self._loop, name="doubaj-realtime", daemon=True)
        self._worker.start()
        log.info("protection en temps réel démarrée sur %s", self.folders)

    def stop(self, timeout: float = 10) -> None:
        self._stop.set()
        self._wake.set()
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout)
            self._observer = None
        if self._worker:
            self._worker.join(timeout)
            self._worker = None
        log.info("protection en temps réel arrêtée")

    # ---------------------------------------------------------------- queue
    def _ignored(self, path: str) -> bool:
        p = os.path.normcase(os.path.abspath(path))
        if any(p == d or p.startswith(d + os.sep) for d in self._ignore):
            return True
        if p.endswith(PARTIAL_SUFFIXES):
            return True
        return is_excluded(path, self.policy.exclusions)

    def submit(self, path: str) -> None:
        if self._ignored(path):
            return
        with self._lock:
            self.stats.events += 1
            self._pending[path] = time.monotonic()
        self._wake.set()

    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def _due(self) -> list[str]:
        now = time.monotonic()
        with self._lock:
            due = [p for p, t in self._pending.items() if now - t >= self.policy.settle_seconds]
            for p in due:
                del self._pending[p]
        return due

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(timeout=0.25)
            self._wake.clear()
            for path in self._due():
                if self._stop.is_set():
                    return
                try:
                    self._handle(path)
                except Exception:          # never let one file kill the protection
                    log.exception("realtime: erreur sur %s", path)
                    self.stats.errors += 1
            if self.pending_count():
                time.sleep(0.1)
                self._wake.set()

    # ---------------------------------------------------------------- scan + policy
    def _scan(self, path: str) -> FileResult | None:
        try:
            size = os.path.getsize(path)
        except OSError:
            return None                    # file vanished (temp file): nothing to do
        if size > self.policy.max_file_size_mb * 1024 * 1024:
            return FileResult(path, Verdict.SKIPPED, size=size, error="limite de taille")
        res = self.engine.scan_file(path)
        res.size = size
        if res.verdict == Verdict.CLEAN:
            for det in self.extra_detectors:
                extra = det(path)
                if extra is not None and extra.is_threat:
                    return extra
        return res

    def _handle(self, path: str) -> None:
        if not os.path.isfile(path):
            return
        res = self._scan(path)
        if res is None:
            return
        if res.verdict == Verdict.ERROR:
            self.stats.errors += 1
        elif res.verdict != Verdict.SKIPPED:
            self.stats.scanned += 1
        if self.on_scanned:
            self.on_scanned(res)
        if not res.is_threat:
            return
        self.stats.threats += 1
        event = RealtimeEvent(res, "alert")
        if (self.policy.auto_quarantine and self.vault is not None
                and res.verdict == Verdict.INFECTED and not is_system_path(path)):
            det = res.detections[0]
            try:
                item = self.vault.quarantine(path, det.name, det.engine)
                event = RealtimeEvent(res, "quarantined", quarantine_id=item.id)
                self.stats.quarantined += 1
            except QuarantineError as e:
                event = RealtimeEvent(res, "quarantine_failed", detail=str(e))
        log.warning("menace temps réel: %s %s -> %s", path,
                    [d.name for d in res.detections], event.action)
        if self.on_alert:
            self.on_alert(event)
