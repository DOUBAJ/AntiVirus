"""Shared data models. No GUI or engine code lives here."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime, timezone


class Verdict(str, enum.Enum):
    """Result of scanning one file.

    INFECTED   : a signature engine (ClamAV) matched a known malware signature.
    SUSPICIOUS : a heuristic/pattern rule (e.g. YARA) matched; NOT proof of infection.
    CLEAN      : the engine scanned the file and found nothing (not a guarantee).
    SKIPPED    : the file was deliberately not scanned (too large, excluded, ...).
    ERROR      : the file could not be scanned (access denied, locked, engine error).
    """

    CLEAN = "clean"
    INFECTED = "infected"
    SUSPICIOUS = "suspicious"
    SKIPPED = "skipped"
    ERROR = "error"


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatCategory(str, enum.Enum):
    VIRUS = "virus"
    TROJAN = "trojan"
    RANSOMWARE = "ransomware"
    SPYWARE = "spyware"
    ADWARE = "adware"
    WORM = "worm"
    PUA = "pua"
    EXPLOIT = "exploit"
    TEST_FILE = "test_file"
    MALWARE = "malware"          # generic, engine gave no finer type
    SUSPICIOUS = "suspicious"    # heuristic only
    UNKNOWN = "unknown"


class ScanType(str, enum.Enum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"
    USB = "usb"
    REALTIME = "realtime"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Detection:
    """One engine finding on one file."""

    engine: str                  # "ClamAV" / "YARA"
    name: str                    # threat/rule name as reported by the engine
    category: ThreatCategory
    severity: Severity
    confirmed: bool              # True only for signature matches


@dataclass
class FileResult:
    path: str
    verdict: Verdict
    detections: list[Detection] = field(default_factory=list)
    size: int | None = None
    sha256: str | None = None
    error: str | None = None
    scanned_at: datetime = field(default_factory=utcnow)

    @property
    def is_threat(self) -> bool:
        return self.verdict in (Verdict.INFECTED, Verdict.SUSPICIOUS)


@dataclass
class ScanProgress:
    """Snapshot sent to the UI. All numbers are real counters from the job."""

    total_files: int | None      # None while still enumerating
    files_done: int
    threats_found: int
    errors: int
    skipped: int
    current_file: str | None
    elapsed_seconds: float
    state: str                   # "running" | "paused" | "cancelled" | "finished" | "failed"

    @property
    def percent(self) -> float | None:
        if not self.total_files:
            return None
        return min(100.0, 100.0 * self.files_done / self.total_files)
