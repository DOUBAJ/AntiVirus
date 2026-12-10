"""Fixtures that start the REAL ClamAV engine (clamscan and clamd).

Signature database used by the tests:
  * If DOUBAJ_CLAMAV_DB points to a folder with the official ClamAV DB
    (main/daily/bytecode .cvd/.cld, from freshclam), it is used.
  * Otherwise a local signature file `doubaj-test.hdb` is generated containing ONLY the
    EICAR test signature (MD5:size:name), in ClamAV's official .hdb format.
    This is a real signature loaded by the real engine, not a mock.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.eicar import EICAR, EICAR_MD5  # noqa: E402

CLAMSCAN = shutil.which("clamscan")
CLAMD = shutil.which("clamd") or (os.path.exists("/usr/sbin/clamd") and "/usr/sbin/clamd") or None

requires_clamav = pytest.mark.skipif(CLAMSCAN is None, reason="ClamAV (clamscan) non installé")
requires_clamd = pytest.mark.skipif(CLAMD is None, reason="clamd non installé")


@pytest.fixture(scope="session")
def clamav_db(tmp_path_factory) -> Path:
    official = os.environ.get("DOUBAJ_CLAMAV_DB")
    if official and Path(official).is_dir():
        return Path(official)
    d = tmp_path_factory.mktemp("clamav-db")
    (d / "doubaj-test.hdb").write_text(f"{EICAR_MD5}:{len(EICAR)}:Doubaj.Test.EICAR\n")
    return d


@pytest.fixture
def eicar_file(tmp_path) -> Path:
    p = tmp_path / "eicar_test.com"
    p.write_bytes(EICAR)
    return p


@pytest.fixture
def clean_file(tmp_path) -> Path:
    p = tmp_path / "rapport.txt"
    p.write_text("Ceci est un document normal. هذا ملف عادي.\n" * 50, encoding="utf-8")
    return p


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def clamd_server(clamav_db, tmp_path_factory):
    """Start a real clamd on 127.0.0.1:<random port> (same transport as on Windows)."""
    if CLAMD is None:
        pytest.skip("clamd non installé")
    work = tmp_path_factory.mktemp("clamd")
    port = _free_port()
    conf = work / "clamd.conf"
    conf.write_text(
        f"DatabaseDirectory {clamav_db}\n"
        f"TCPSocket {port}\nTCPAddr 127.0.0.1\n"
        "Foreground yes\nLogFile {}\n".format(work / "clamd.log")
        + "MaxFileSize 200M\nMaxScanSize 400M\nStreamMaxLength 200M\n"
    )
    proc = subprocess.Popen([CLAMD, "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    from doubaj.scanner.clamav_engine import ClamdBackend
    backend = ClamdBackend("127.0.0.1", port, timeout=30)
    deadline = time.time() + 120
    while time.time() < deadline:
        if proc.poll() is not None:
            pytest.fail(f"clamd s'est arrêté: {proc.stderr.read().decode(errors='replace')}")
        if backend.ping():
            break
        time.sleep(0.3)
    else:
        proc.kill()
        pytest.fail("clamd n'a pas démarré")
    yield backend
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
