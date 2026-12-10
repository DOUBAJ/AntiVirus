"""Phase 6: USB protection. Drive detection is tested with a provider that exposes
real folders as drives; the Win32 provider itself is exercised on the Windows CI."""
from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

from doubaj.core.models import Verdict
from doubaj.quarantine.vault import QuarantineVault
from doubaj.usb.drives import DriveInfo, LinuxDriveProvider, default_provider, human_size
from doubaj.usb.watcher import UsbWatcher, inspect_autorun, scan_drive
from tests.conftest import requires_clamd
from tests.eicar import EICAR


class FolderDrives:
    """Exposes folders as removable drives (stands in for plugging a key)."""

    def __init__(self):
        self.drives: dict[str, DriveInfo] = {}
        self.calls = 0

    def plug(self, folder: Path, label="CLE_USB", size=16 * 1024 ** 3):
        self.drives[str(folder)] = DriveInfo(str(folder), label, "FAT32", size, size // 2, "usb")

    def unplug(self, folder: Path):
        self.drives.pop(str(folder), None)

    def removable_drives(self):
        self.calls += 1
        return list(self.drives.values())


def wait_for(cond, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_human_size_and_display():
    assert human_size(0) == "0 o"
    assert human_size(16 * 1024 ** 3) == "16.0 Go"
    d = DriveInfo("E:\\", "KINGSTON", "FAT32", 8 * 1024 ** 3, 0)
    assert d.display_name == "KINGSTON (E:)" and d.size_text == "8.0 Go"
    assert DriveInfo("F:\\", "", "exFAT", 1, 1).display_name == "Disque amovible (F:)"


def test_insert_and_remove_events(tmp_path):
    prov = FolderDrives()
    inserted, removed = [], []
    w = UsbWatcher(prov, interval=0.1, on_inserted=inserted.append, on_removed=removed.append)
    existing = tmp_path / "deja_branchee"
    existing.mkdir()
    prov.plug(existing)
    w.start()                                 # already-present drive is not reported as new
    try:
        key = tmp_path / "E"
        key.mkdir()
        prov.plug(key, "KINGSTON", 32 * 1024 ** 3)
        assert wait_for(lambda: inserted)
        assert inserted[0].label == "KINGSTON" and inserted[0].size_text == "32.0 Go"
        assert len(inserted) == 1
        prov.unplug(key)
        assert wait_for(lambda: removed)
        assert removed[0].root == str(key)
        assert [d.root for d in w.drives] == [str(existing)]
    finally:
        w.stop()


def test_device_change_notification_is_immediate(tmp_path):
    prov = FolderDrives()
    inserted = []
    w = UsbWatcher(prov, interval=60, on_inserted=inserted.append)
    w.start()
    try:
        prov.plug(tmp_path)
        w.notify_device_change()             # what the GUI does on WM_DEVICECHANGE
        assert wait_for(lambda: inserted, timeout=3)
    finally:
        w.stop()


def test_provider_failure_does_not_crash(tmp_path):
    class Broken:
        def removable_drives(self):
            raise OSError("périphérique déconnecté")
    w = UsbWatcher(Broken(), interval=0.05)
    w.poll_now()
    assert w.drives == []


def test_autorun_detection(tmp_path):
    (tmp_path / "AUTORUN.INF").write_text(
        "[AutoRun]\nopen=\"setup.exe\" /silent\nicon=setup.exe,0\n"
        "shell\\open\\command=rundll32.exe payload.dll\n", encoding="utf-8")
    f = inspect_autorun(str(tmp_path))
    assert f is not None and "setup.exe" in f.targets and "rundll32.exe" in f.targets
    r = f.as_result()
    assert r.verdict == Verdict.SUSPICIOUS and r.detections[0].confirmed is False


def test_autorun_benign_or_absent(tmp_path):
    assert inspect_autorun(str(tmp_path)) is None
    (tmp_path / "autorun.inf").write_text("[AutoRun]\nlabel=Mes photos\nicon=photo.ico\n")
    assert inspect_autorun(str(tmp_path)) is None
    (tmp_path / "autorun.inf").write_bytes(b"\xff\xfe garbage [[[")
    inspect_autorun(str(tmp_path))           # must not raise


def test_nothing_is_executed_from_drive(tmp_path, monkeypatch):
    """Guard: scanning a drive must never start a process from it."""
    import subprocess
    started = []
    real_popen = subprocess.Popen

    def spy(args, *a, **kw):
        started.append(args)
        return real_popen(args, *a, **kw)
    monkeypatch.setattr(subprocess, "Popen", spy)
    monkeypatch.setattr(os, "startfile", lambda *a, **k: started.append(a), raising=False)
    (tmp_path / "autorun.inf").write_text("[autorun]\nopen=evil.exe\n")
    (tmp_path / "evil.exe").write_bytes(b"MZ")

    class NoopEngine:
        name = "noop"
        def scan_file(self, p):
            from doubaj.core.models import FileResult
            return FileResult(p, Verdict.CLEAN)
    summary, finding = scan_drive(NoopEngine(), DriveInfo(str(tmp_path), "K", "FAT32", 1, 1))
    assert started == []
    assert finding and finding.targets == ["evil.exe"]


@requires_clamd
def test_scan_drive_real_engine_and_quarantine_offer(clamd_server, tmp_path):
    key = tmp_path / "F"
    (key / "Photos").mkdir(parents=True)
    for i in range(10):
        (key / "Photos" / f"img{i}.jpg").write_bytes(os.urandom(2048))
    bad = key / "Photos.exe"
    bad.write_bytes(EICAR)
    (key / "autorun.inf").write_text("[autorun]\nopen=Photos.exe\n")
    drive = DriveInfo(str(key), "CLE", "FAT32", 4 * 1024 ** 3, 1024 ** 3)
    summary, finding = scan_drive(clamd_server, drive)
    assert summary.state == "finished" and summary.files_scanned == 12
    verdicts = {Path(t.path).name: t.verdict for t in summary.threats}
    assert verdicts == {"Photos.exe": Verdict.INFECTED, "autorun.inf": Verdict.SUSPICIOUS}
    assert bad.exists()                      # scan never removes: quarantine is proposed
    vault = QuarantineVault(tmp_path / "vault")
    vault.quarantine(str(bad), summary.threats[0].detections[0].name, "ClamAV")
    assert not bad.exists() and len(list((key / "Photos").iterdir())) == 10


def test_linux_provider_runs():
    assert isinstance(LinuxDriveProvider().removable_drives(), list)


@pytest.mark.skipif(sys.platform != "win32", reason="API Win32 uniquement")
def test_windows_provider_real_api():
    prov = default_provider()
    drives = prov.removable_drives()      # must not raise or pop up dialogs
    assert all(d.root[1:] == ":\\" for d in drives)
    assert all(d.root != "C:\\" for d in drives)
    assert prov._bus_type("C") is not None   # IOCTL works on the system disk
