"""ClamAV integration.

Two real backends, same interface:

* ClamdBackend    - talks to clamd (clamd.exe on Windows) over TCP or a Unix socket
                    using the documented clamd protocol (PING, VERSION, SCAN, INSTREAM).
                    The signature DB stays loaded in memory, so per-file scans are fast.
* ClamscanBackend - runs clamscan(.exe) as a subprocess. Slow start (loads the DB each
                    call) but needs no running service. Used as a fallback.

Nothing in this module fakes a result: if the engine is missing or fails, callers get
an exception or Verdict.ERROR, never "clean".
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Protocol

from doubaj.core.models import FileResult, Verdict
from doubaj.detection.classifier import classify_clamav

EXE = ".exe" if sys.platform == "win32" else ""
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


class EngineUnavailable(RuntimeError):
    """ClamAV binary/daemon/database not found or not responding."""


@dataclass
class EngineInfo:
    backend: str
    version: str          # e.g. "ClamAV 1.5.5/27850/Wed Dec  9 08:00:00 2026"
    db_version: str | None
    db_date: str | None


def _parse_version(raw: str) -> tuple[str | None, str | None]:
    parts = raw.strip().split("/")
    if len(parts) >= 3:
        return parts[1], "/".join(parts[2:])
    return None, None


class ClamAVBackend(Protocol):
    name: str

    def info(self) -> EngineInfo: ...
    def scan_file(self, path: str) -> FileResult: ...


# --------------------------------------------------------------------------- clamd
_SCAN_LINE = re.compile(r"^(?P<path>.*): (?P<rest>.+?) ?(?P<status>FOUND|OK|ERROR)$")


class ClamdBackend:
    name = "clamd"

    def __init__(self, host: str = "127.0.0.1", port: int = 3310,
                 unix_socket: str | None = None, timeout: float = 120.0):
        self.host, self.port, self.unix_socket, self.timeout = host, port, unix_socket, timeout

    def _connect(self) -> socket.socket:
        try:
            if self.unix_socket:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(self.timeout)
                s.connect(self.unix_socket)
            else:
                s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            return s
        except OSError as e:
            raise EngineUnavailable(f"clamd not reachable: {e}") from e

    def _command(self, cmd: str, payload: Iterable[bytes] | None = None) -> str:
        # 'z' prefix = NUL-terminated command/response (clamd protocol).
        with self._connect() as s:
            s.sendall(b"z" + cmd.encode("utf-8") + b"\0")
            if payload is not None:
                for chunk in payload:
                    s.sendall(struct.pack("!L", len(chunk)) + chunk)
                s.sendall(struct.pack("!L", 0))
            buf = bytearray()
            while True:
                data = s.recv(65536)
                if not data:
                    break
                buf += data
                if buf.endswith(b"\0"):
                    break
        return buf.rstrip(b"\0").decode("utf-8", errors="replace").strip()

    def ping(self) -> bool:
        try:
            return self._command("PING") == "PONG"
        except EngineUnavailable:
            return False

    def info(self) -> EngineInfo:
        raw = self._command("VERSION")
        dbv, dbd = _parse_version(raw)
        return EngineInfo(self.name, raw, dbv, dbd)

    def reload(self) -> str:
        return self._command("RELOAD")

    def _result_from_line(self, path: str, line: str) -> FileResult:
        # "<path>: Eicar-Test-Signature FOUND" | "<path>: OK" | "<path>: <msg> ERROR"
        if line.endswith(" FOUND"):
            name = line[: -len(" FOUND")].rsplit(": ", 1)[-1]
            return FileResult(path, Verdict.INFECTED, [classify_clamav(name)])
        if line.endswith(": OK") or line == "stream: OK":
            return FileResult(path, Verdict.CLEAN)
        msg = line.rsplit(": ", 1)[-1].removesuffix(" ERROR")
        return FileResult(path, Verdict.ERROR, error=msg or line)

    def scan_file(self, path: str) -> FileResult:
        """Ask clamd to open the file itself (clamd must have read access)."""
        try:
            line = self._command(f"SCAN {os.path.abspath(path)}")
        except EngineUnavailable as e:
            return FileResult(path, Verdict.ERROR, error=str(e))
        return self._result_from_line(path, line)

    def scan_stream(self, path: str, chunk: int = 256 * 1024) -> FileResult:
        """Read the file in *our* process and stream it to clamd (INSTREAM).

        Used when clamd's service account cannot read the file but the user can.
        """
        def chunks():
            with open(path, "rb") as f:
                while block := f.read(chunk):
                    yield block
        try:
            line = self._command("INSTREAM", chunks())
        except OSError as e:
            return FileResult(path, Verdict.ERROR, error=str(e))
        return self._result_from_line(path, line.replace("stream:", f"{path}:", 1))


# ------------------------------------------------------------------------ clamscan
class ClamscanBackend:
    name = "clamscan"

    def __init__(self, clamscan_path: str, database_dir: str | None = None,
                 scan_archives: bool = True, extra_args: list[str] | None = None):
        self.exe = clamscan_path
        self.database_dir = database_dir
        self.scan_archives = scan_archives
        self.extra_args = extra_args or []

    def _base_args(self) -> list[str]:
        args = [self.exe, "--no-summary", "--stdout"]
        if self.database_dir:
            args.append(f"--database={self.database_dir}")
        if not self.scan_archives:
            args.append("--scan-archive=no")
        return args + self.extra_args

    def info(self) -> EngineInfo:
        args = [self.exe, "--version"]
        if self.database_dir:
            args.append(f"--database={self.database_dir}")
        out = subprocess.run(args, capture_output=True, text=True, timeout=60,
                             creationflags=_CREATE_NO_WINDOW)
        raw = out.stdout.strip()
        dbv, dbd = _parse_version(raw)
        return EngineInfo(self.name, raw, dbv, dbd)

    def scan_file(self, path: str) -> FileResult:
        return next(iter(self.scan_files([path])))

    @staticmethod
    def _needs_stdin(path: str) -> bool:
        """clamscan.exe reads --file-list in the ANSI code page, so paths with Arabic or
        other non-ASCII characters are sent through stdin instead."""
        return sys.platform == "win32" and not path.isascii()

    def scan_via_stdin(self, path: str) -> FileResult:
        try:
            with open(path, "rb") as f:
                proc = subprocess.run(self._base_args() + ["-"], stdin=f, capture_output=True,
                                      text=True, errors="replace", creationflags=_CREATE_NO_WINDOW)
        except OSError as e:
            return FileResult(path, Verdict.ERROR, error=e.strerror or str(e))
        for line in proc.stdout.splitlines():
            line = line.rstrip()
            if line.endswith(" FOUND"):
                name = line[: -len(" FOUND")].rsplit(": ", 1)[-1]
                return FileResult(path, Verdict.INFECTED, [classify_clamav(name)])
            if line.endswith(": OK"):
                return FileResult(path, Verdict.CLEAN)
        err = (proc.stderr.strip().splitlines() or [f"clamscan exit code {proc.returncode}"])[-1]
        return FileResult(path, Verdict.ERROR, error=err)

    def scan_files(self, paths: list[str], force_stdin: bool = False) -> list[FileResult]:
        """One clamscan process for many files (DB loaded once)."""
        stdin_paths = {p for p in paths if force_stdin or self._needs_stdin(p)}
        if stdin_paths:
            listed = [p for p in paths if p not in stdin_paths]
            by_path = {p: self.scan_via_stdin(p) for p in stdin_paths}
            if listed:
                by_path.update(zip(listed, self.scan_files(listed)))
            return [by_path[p] for p in paths]
        import tempfile
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8") as lst:
            lst.write("\n".join(paths))
            list_path = lst.name
        try:
            proc = subprocess.run(self._base_args() + [f"--file-list={list_path}"],
                                  capture_output=True, text=True, errors="replace",
                                  creationflags=_CREATE_NO_WINDOW)
        finally:
            os.unlink(list_path)
        # exit codes: 0 = clean, 1 = virus found, 2 = error
        found: dict[str, FileResult] = {}
        for line in proc.stdout.splitlines():
            line = line.rstrip()
            if line.endswith(" FOUND"):
                p, name = line[: -len(" FOUND")].rsplit(": ", 1)
                found[p] = FileResult(p, Verdict.INFECTED, [classify_clamav(name)])
            elif line.endswith(": OK"):
                p = line[: -len(": OK")]
                found.setdefault(p, FileResult(p, Verdict.CLEAN))
            elif line.endswith(" ERROR") and ": " in line:
                p, msg = line.rsplit(": ", 1)
                found.setdefault(p, FileResult(p, Verdict.ERROR, error=msg))
        results = []
        for p in paths:
            r = found.get(p) or found.get(os.path.abspath(p))
            if r is None:
                err = proc.stderr.strip().splitlines()[-1:] or [f"clamscan exit code {proc.returncode}"]
                r = FileResult(p, Verdict.ERROR, error=err[0])
            r.path = p
            results.append(r)
        return results


# ------------------------------------------------------------------------- locator
def find_clamav_dir(configured: str = "", app_dir: Path | None = None) -> Path | None:
    """Locate the ClamAV binaries: settings -> bundled engines/clamav -> PATH."""
    candidates: list[Path] = []
    if configured:
        candidates.append(Path(configured))
    if app_dir:
        candidates.append(app_dir / "engines" / "clamav")
    if sys.platform == "win32":
        candidates.append(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClamAV")
    for c in candidates:
        if (c / f"clamscan{EXE}").is_file():
            return c
    found = shutil.which("clamscan")
    return Path(found).parent if found else None


def database_present(db_dir: Path) -> bool:
    exts = {".cvd", ".cld", ".cud", ".hdb", ".hsb", ".ndb", ".ldb", ".mdb", ".msb", ".yar", ".yara", ".cdb", ".ign2"}
    return db_dir.is_dir() and any(p.suffix in exts for p in db_dir.iterdir())


def open_engine(*, clamav_dir: str = "", db_dir: str = "", app_dir: Path | None = None,
                clamd_host: str = "127.0.0.1", clamd_port: int = 3310,
                clamd_unix_socket: str | None = None, prefer_clamd: bool = True,
                scan_archives: bool = True) -> ClamAVBackend:
    """Return a working backend or raise EngineUnavailable with a clear reason."""
    if prefer_clamd:
        d = ClamdBackend(clamd_host, clamd_port, clamd_unix_socket)
        if d.ping():
            return d
    bindir = find_clamav_dir(clamav_dir, app_dir)
    if bindir is None:
        raise EngineUnavailable("ClamAV introuvable (clamscan). Installez-le dans engines/clamav.")
    if db_dir and not database_present(Path(db_dir)):
        raise EngineUnavailable(f"Base de signatures ClamAV absente dans {db_dir}. Lancez une mise à jour.")
    return ClamscanBackend(str(bindir / f"clamscan{EXE}"), db_dir or None, scan_archives)
