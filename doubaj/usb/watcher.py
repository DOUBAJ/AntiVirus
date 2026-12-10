"""Watches for removable drives being plugged in / removed and scans them on request.

Detection is by polling the drive list every `interval` seconds (reliable, needs no
window or admin rights). The GUI can also call `poll_now()` when Qt receives
WM_DEVICECHANGE, so a new key appears instantly.

The application NEVER opens or runs files from the drive. autorun.inf is only read
as text and reported. Scanning after insertion does not guarantee that a threat could
not reach the system first (documented in LIMITATIONS.md).
"""
from __future__ import annotations

import configparser
import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from doubaj.core.models import (Detection, FileResult, ScanType, Severity, ThreatCategory,
                                Verdict)
from doubaj.scanner.scan_job import ScanJob, ScanSummary
from doubaj.usb.drives import DriveInfo, DriveProvider, default_provider

log = logging.getLogger("doubaj.usb")

EXECUTABLE_EXT = (".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
                  ".wsf", ".ps1", ".lnk", ".dll", ".hta")


class UsbWatcher:
    def __init__(self, provider: DriveProvider | None = None, *, interval: float = 2.0,
                 on_inserted: Callable[[DriveInfo], None] | None = None,
                 on_removed: Callable[[DriveInfo], None] | None = None):
        self.provider = provider or default_provider()
        self.interval = interval
        self.on_inserted = on_inserted
        self.on_removed = on_removed
        self._known: dict[str, DriveInfo] = {}
        self._stop = threading.Event()
        self._poke = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def drives(self) -> list[DriveInfo]:
        with self._lock:
            return list(self._known.values())

    def poll_now(self) -> None:
        """Compare the current drive list with the previous one and fire callbacks."""
        try:
            current = {d.root: d for d in self.provider.removable_drives()}
        except Exception:
            log.exception("drive enumeration failed")
            return
        with self._lock:
            added = [d for r, d in current.items() if r not in self._known]
            removed = [d for r, d in self._known.items() if r not in current]
            self._known = current
        for d in removed:
            log.info("USB retiré: %s", d.root)
            if self.on_removed:
                self.on_removed(d)
        for d in added:
            log.info("USB détecté: %s %s %s", d.root, d.label, d.size_text)
            if self.on_inserted:
                self.on_inserted(d)

    def start(self, report_existing: bool = False) -> None:
        if not report_existing:
            with self._lock:
                self._known = {d.root: d for d in self.provider.removable_drives()}
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="doubaj-usb", daemon=True)
        self._thread.start()

    def notify_device_change(self) -> None:
        self._poke.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            self.poll_now()
            self._poke.wait(self.interval)
            self._poke.clear()

    def stop(self) -> None:
        self._stop.set()
        self._poke.set()
        if self._thread:
            self._thread.join(5)
            self._thread = None


# --------------------------------------------------------------------- autorun.inf
@dataclass
class AutorunFinding:
    path: str
    targets: list[str] = field(default_factory=list)

    def as_result(self) -> FileResult:
        names = ", ".join(self.targets)
        return FileResult(self.path, Verdict.SUSPICIOUS, [Detection(
            "DOUBAJ-USB", f"Autorun.Executable ({names})", ThreatCategory.SUSPICIOUS,
            Severity.MEDIUM, confirmed=False)])


def inspect_autorun(root: str) -> AutorunFinding | None:
    """Read autorun.inf as text (never executed) and list executables it launches."""
    path = None
    try:
        for name in os.listdir(root):
            if name.lower() == "autorun.inf":
                path = os.path.join(root, name)
                break
    except OSError:
        return None
    if not path or not os.path.isfile(path):
        return None
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            cp.read_string(f.read()[:64_000])
    except (OSError, configparser.Error):
        return AutorunFinding(path, ["<autorun.inf illisible>"])
    targets = []
    for section in cp.sections():
        if section.lower() != "autorun":
            continue
        for key, value in cp.items(section):
            if key.lower() in ("open", "shellexecute") or key.lower().startswith("shell\\") \
                    or key.lower().endswith("\\command"):
                v = value.strip()
                if v.startswith('"'):
                    target = v[1:].split('"', 1)[0]
                else:
                    target = v.split()[0] if v else ""
                if target.lower().endswith(EXECUTABLE_EXT):
                    targets.append(target)
    return AutorunFinding(path, targets) if targets else None


def scan_drive(engine, drive: DriveInfo, **job_kwargs) -> tuple[ScanSummary, AutorunFinding | None]:
    """Scan every file on the drive with the real engine. Nothing is executed or moved;
    the caller proposes quarantine to the user for the threats found."""
    job = ScanJob(engine, ScanType.USB, [Path(drive.root)], **job_kwargs)
    summary = job.run()
    finding = inspect_autorun(drive.root)
    if finding:
        if not any(t.path == finding.path for t in summary.threats):
            summary.threats.append(finding.as_result())
    return summary, finding
