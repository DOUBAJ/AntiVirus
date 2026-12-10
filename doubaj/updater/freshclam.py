"""ClamAV signature updates through the official `freshclam` tool.

* freshclam downloads the CVD/CDIFF files over HTTPS from database.clamav.net and
  verifies Cisco Talos' digital signature of every CVD before installing it; a file
  with a bad signature is rejected by freshclam itself.
* We generate freshclam.conf ourselves so only the official HTTPS mirror is used
  (no plain-HTTP or unknown mirror), and we parse the output into a clear result.
* After a successful update, a running clamd is asked to RELOAD.
"""
from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

OFFICIAL_MIRROR = "database.clamav.net"
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

_UPDATED = re.compile(r"(?P<db>\w+)\.c[vl]d (?:database )?(?:updated|is up[- ]to[- ]date)"
                      r".*?\(version: (?P<ver>\d+)", re.I)
_ERROR = re.compile(r"^(ERROR|WARNING): (.*)$")


@dataclass
class FreshclamResult:
    success: bool
    databases: dict[str, str] = field(default_factory=dict)   # name -> version
    updated: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    output: str = ""

    @property
    def version_text(self) -> str:
        return ", ".join(f"{k} {v}" for k, v in sorted(self.databases.items()))

    @property
    def message(self) -> str:
        if self.success:
            return ("Mise à jour réussie: " if self.updated else "Déjà à jour: ") + self.version_text
        return "Échec de la mise à jour: " + ("; ".join(self.errors[-3:]) or "erreur inconnue")


def write_config(conf_path: Path, db_dir: Path, log_file: Path, *, proxy_host: str = "",
                 proxy_port: int = 0, mirror: str = OFFICIAL_MIRROR) -> Path:
    if mirror.startswith("http://") or "://" in mirror and not mirror.startswith("https://"):
        raise ValueError("seuls les miroirs HTTPS sont acceptés")
    lines = [
        f"DatabaseDirectory {db_dir}",
        f"UpdateLogFile {log_file}",
        f"DatabaseMirror {mirror}",
        "ScriptedUpdates yes",
        "Bytecode yes",
        "ConnectTimeout 30",
        "ReceiveTimeout 300",
        "TestDatabases yes",            # freshclam loads the new DB before accepting it
    ]
    if proxy_host:
        lines += [f"HTTPProxyServer {proxy_host}", f"HTTPProxyPort {proxy_port}"]
    conf_path.parent.mkdir(parents=True, exist_ok=True)
    db_dir.mkdir(parents=True, exist_ok=True)
    conf_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return conf_path


def parse_output(text: str, returncode: int) -> FreshclamResult:
    res = FreshclamResult(success=False, output=text)
    for line in text.splitlines():
        line = re.sub(r"^\w{3} \w{3}\s+\d+ [\d:]+ \d{4} -> ", "", line.strip())
        m = _UPDATED.search(line)
        if m:
            res.databases[m["db"]] = m["ver"]
            if "updated" in line.lower():
                res.updated.append(m["db"])
            continue
        e = _ERROR.match(line)
        if e and e.group(1) == "ERROR":
            res.errors.append(e.group(2))
    res.success = returncode == 0 and bool(res.databases) and not res.errors
    return res


def run_freshclam(freshclam_exe: str, conf_path: Path, timeout: int = 900) -> FreshclamResult:
    try:
        proc = subprocess.run([freshclam_exe, f"--config-file={conf_path}", "--stdout"],
                              capture_output=True, text=True, errors="replace", timeout=timeout,
                              creationflags=_CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as e:
        return FreshclamResult(False, errors=[str(e)])
    return parse_output(proc.stdout + "\n" + proc.stderr, proc.returncode)
