"""Starts the bundled clamd (clamd.exe) locally when it is not already running.

clamd listens on 127.0.0.1 only. It keeps the signature database in memory, which makes
per-file scanning fast (clamscan reloads millions of signatures on every call).
"""
from __future__ import annotations

import logging
import subprocess
import sys
import time
from pathlib import Path

from doubaj.scanner.clamav_engine import EXE, ClamdBackend, database_present

log = logging.getLogger("doubaj.clamd")
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


class ClamdManager:
    def __init__(self, clamd_exe: Path, db_dir: Path, work_dir: Path, *,
                 host: str = "127.0.0.1", port: int = 3310, max_file_size_mb: int = 200):
        self.exe = Path(clamd_exe)
        self.db_dir = Path(db_dir)
        self.work_dir = Path(work_dir)
        self.host, self.port = host, port
        self.max_mb = max_file_size_mb
        self.proc: subprocess.Popen | None = None

    @classmethod
    def from_dir(cls, clamav_dir: Path, db_dir: Path, work_dir: Path, **kw) -> "ClamdManager | None":
        exe = Path(clamav_dir) / f"clamd{EXE}"
        if not exe.is_file():
            alt = Path("/usr/sbin/clamd")
            exe = alt if alt.is_file() and sys.platform != "win32" else exe
        return cls(exe, db_dir, work_dir, **kw) if exe.is_file() else None

    @property
    def backend(self) -> ClamdBackend:
        return ClamdBackend(self.host, self.port, timeout=120)

    def write_config(self) -> Path:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        conf = self.work_dir / "clamd.conf"
        conf.write_text("\n".join([
            f"DatabaseDirectory {self.db_dir}",
            f"TCPSocket {self.port}",
            f"TCPAddr {self.host}",
            "Foreground yes",
            f"LogFile {self.work_dir / 'clamd.log'}",
            "LogFileMaxSize 5M",
            f"MaxFileSize {self.max_mb}M",
            f"MaxScanSize {self.max_mb * 2}M",
            f"StreamMaxLength {self.max_mb}M",
            "MaxThreads 4",
        ]) + "\n", encoding="utf-8")
        return conf

    def ensure_running(self, timeout: float = 180) -> ClamdBackend:
        b = self.backend
        if b.ping():
            return b
        if not database_present(self.db_dir):
            raise RuntimeError("base de signatures absente: lancez une mise à jour")
        conf = self.write_config()
        log.info("démarrage de clamd: %s", self.exe)
        self.proc = subprocess.Popen([str(self.exe), "-c", str(conf)], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, creationflags=_CREATE_NO_WINDOW)
        end = time.time() + timeout
        while time.time() < end:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode(errors="replace") if self.proc.stderr else ""
                raise RuntimeError(f"clamd s'est arrêté: {err.strip()[-300:]}")
            if b.ping():
                return b
            time.sleep(0.5)
        self.stop()
        raise RuntimeError("clamd n'a pas démarré à temps")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
