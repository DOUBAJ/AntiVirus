"""Phase 9: Windows-specific security tests (run on the Windows CI runner)."""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from pathlib import Path

import pytest

from doubaj.core.models import ScanType, Verdict
from doubaj.quarantine.vault import QuarantineError, QuarantineVault
from doubaj.scanner.scan_job import ScanJob
from tests.conftest import requires_clamd
from tests.eicar import EICAR

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="tests Windows uniquement")

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3


def icacls(*args) -> str:
    return subprocess.run(["icacls", *map(str, args)], capture_output=True, text=True,
                          encoding="mbcs", errors="replace").stdout


@pytest.fixture
def locked_file(tmp_path):
    """A file held open by another handle with NO sharing (like a running process or Office)."""
    p = tmp_path / "verrouillé.exe"
    p.write_bytes(EICAR)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = ctypes.c_void_p
    h = k32.CreateFileW(str(p), GENERIC_READ, 0, None, OPEN_EXISTING, 0, None)
    assert h not in (None, ctypes.c_void_p(-1).value)
    yield p
    k32.CloseHandle(ctypes.c_void_p(h))


def test_vault_acl_restricted(tmp_path):
    v = QuarantineVault(tmp_path / "vault")
    assert v.protected
    out = icacls(v.dir)
    assert "(I)" not in out                         # inheritance removed
    assert "NT AUTHORITY\\SYSTEM" in out or "AUTORITE NT\\Système" in out
    assert "Everyone" not in out and "BUILTIN\\Users" not in out
    assert os.environ["USERNAME"].lower() in out.lower()


def test_vault_files_inherit_restricted_acl(tmp_path):
    v = QuarantineVault(tmp_path / "vault")
    f = tmp_path / "x.exe"
    f.write_bytes(EICAR)
    item = v.quarantine(str(f), "EICAR", "ClamAV")
    out = icacls(v.dir / item.stored_file)
    assert "BUILTIN\\Users" not in out and "Everyone" not in out


@requires_clamd
def test_locked_file_reported_as_error(clamd_server, locked_file):
    s = ScanJob(clamd_server, ScanType.CUSTOM, [locked_file.parent]).run()
    assert s.state == "finished"
    assert [e.path for e in s.errors] == [str(locked_file)]
    assert s.files_scanned == 0 and not s.threats   # never reported clean


def test_locked_file_quarantine_rolls_back(tmp_path, locked_file):
    v = QuarantineVault(tmp_path / "vault")
    with pytest.raises(QuarantineError):
        v.quarantine(str(locked_file), "EICAR", "ClamAV")
    assert v.items() == [] and not list(v.dir.glob("*.dqf"))


def test_file_open_in_other_process_cannot_be_deleted_rollback(tmp_path):
    """File readable but impossible to delete (shared read, no delete share)."""
    p = tmp_path / "ouvert.exe"
    p.write_bytes(EICAR)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = ctypes.c_void_p
    FILE_SHARE_READ = 1
    h = k32.CreateFileW(str(p), GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, 0, None)
    v = QuarantineVault(tmp_path / "vault")
    try:
        with pytest.raises(QuarantineError, match="verrouillé"):
            v.quarantine(str(p), "EICAR", "ClamAV")
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))
    assert p.read_bytes() == EICAR and v.items() == [] and not list(v.dir.glob("*.dqf"))


@requires_clamd
def test_access_denied_by_acl_reported(clamd_server, tmp_path):
    p = tmp_path / "interdit.txt"
    p.write_text("secret")
    user = os.environ["USERNAME"]
    icacls(p, "/deny", f"{user}:(RD)")                 # deny "read data" only
    try:
        s = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path]).run()
    finally:
        out = icacls(p, "/remove:d", user) + icacls(p, "/reset")
    assert s.state == "finished"
    assert [Path(e.path).name for e in s.errors] == ["interdit.txt"], s.errors
    assert p.read_text() == "secret", out


def test_system_paths_detected():
    from doubaj.quarantine.vault import is_system_path
    windir = os.environ["WINDIR"]
    assert is_system_path(os.path.join(windir, "System32", "kernel32.dll"))
    assert is_system_path(os.path.join(os.environ["ProgramFiles"], "x", "y.exe"))
    assert not is_system_path(os.path.join(os.environ["USERPROFILE"], "Downloads", "a.exe"))


def test_quick_scan_targets_exist():
    from doubaj.scanner.targets import fixed_drives, quick_scan_targets
    t = quick_scan_targets()
    assert t and all(p.exists() for p in t)
    assert any("Downloads" in str(p) or "Temp" in str(p) for p in t)
    assert Path("C:\\") in fixed_drives()


def test_default_data_dir_is_per_user(monkeypatch):
    from doubaj.core.config import default_data_dir
    monkeypatch.delenv("DOUBAJ_DATA_DIR", raising=False)
    assert str(default_data_dir()).lower().startswith(os.environ["LOCALAPPDATA"].lower())
