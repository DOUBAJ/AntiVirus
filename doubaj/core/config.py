"""Paths and settings. Windows-first, but runs on any OS for development/testing."""
from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"


def app_dir() -> Path:
    """Folder containing the program's resources (assets, engines, rules).

    Frozen build: PyInstaller's resource folder (`_internal` next to the EXE)."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parents[2]


def exe_dir() -> Path:
    """Folder containing DOUBAJ_Antivirus.exe (or the source checkout)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def default_data_dir() -> Path:
    """Per-user data: %LOCALAPPDATA%\\DOUBAJ Antivirus on Windows.

    The portable edition sets DOUBAJ_DATA_DIR to a folder next to the EXE.
    """
    env = os.environ.get("DOUBAJ_DATA_DIR")
    if env:
        return Path(env)
    if (exe_dir() / "portable.flag").is_file():          # portable edition: data next to the EXE
        return exe_dir() / "data"
    if IS_WINDOWS:
        # per-user data: each Windows account has its own quarantine and history
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        return Path(base) / "DOUBAJ Antivirus"
    return Path.home() / ".local" / "share" / "doubaj-antivirus"


@dataclass
class Settings:
    language: str = "fr"                       # "fr" (LTR) or "ar" (RTL)
    clamav_dir: str = ""                       # empty = <app_dir>/engines/clamav
    clamav_db_dir: str = ""                    # empty = <data_dir>/clamav-db
    clamd_host: str = "127.0.0.1"
    clamd_port: int = 3310
    prefer_clamd: bool = True                  # clamd keeps the DB in memory (fast)
    max_file_size_mb: int = 200                # bigger files are reported SKIPPED, never "clean"
    scan_archives: bool = True
    exclusions: list[str] = field(default_factory=list)
    realtime_enabled: bool = False
    realtime_auto_quarantine: bool = False     # default: alert only, user decides
    usb_prompt_on_insert: bool = True

    @classmethod
    def load(cls, path: Path) -> "Settings":
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)


@dataclass
class AppPaths:
    data_dir: Path

    @property
    def settings_file(self) -> Path:
        return self.data_dir / "settings.json"

    @property
    def database_file(self) -> Path:
        return self.data_dir / "doubaj.sqlite3"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def clamav_db_dir(self) -> Path:
        return self.data_dir / "clamav-db"

    @property
    def yara_rules_dir(self) -> Path:
        return self.data_dir / "yara-rules"

    def ensure(self) -> "AppPaths":
        for p in (self.data_dir, self.quarantine_dir, self.log_dir, self.clamav_db_dir, self.yara_rules_dir):
            p.mkdir(parents=True, exist_ok=True)
        return self
