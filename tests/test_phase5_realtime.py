"""Phase 5: real-time protection with real file-system events and the real engine."""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from doubaj.core.config import app_dir
from doubaj.core.models import Verdict
from doubaj.detection.yara_engine import YaraEngine
from doubaj.quarantine.vault import QuarantineVault
from doubaj.realtime.monitor import RealtimeMonitor, RealtimePolicy
from tests.conftest import requires_clamd
from tests.eicar import EICAR

pytestmark = requires_clamd
TIMEOUT = 15


def wait_for(cond, timeout=TIMEOUT):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def watched(tmp_path):
    d = tmp_path / "Downloads"
    d.mkdir()
    return d


@pytest.fixture
def make_monitor(clamd_server, tmp_path):
    monitors = []

    def _make(folder, auto=False, **kw):
        alerts, scanned = [], []
        vault = QuarantineVault(tmp_path / "vault")
        m = RealtimeMonitor(clamd_server, [folder], vault=vault,
                            policy=RealtimePolicy(auto_quarantine=auto, settle_seconds=0.3),
                            on_alert=alerts.append, on_scanned=scanned.append, **kw)
        m.start()
        time.sleep(0.2)
        monitors.append(m)
        return m, alerts, scanned, vault
    yield _make
    for m in monitors:
        m.stop()


def test_new_infected_file_alert_only(make_monitor, watched):
    m, alerts, _, vault = make_monitor(watched)
    p = watched / "eicar.com"
    p.write_bytes(EICAR)
    assert wait_for(lambda: alerts), "aucune alerte"
    ev = alerts[0]
    assert ev.action == "alert" and ev.result.verdict == Verdict.INFECTED
    assert Path(ev.result.path) == p
    time.sleep(0.5)
    assert p.exists() and vault.items() == []       # default policy never removes the file
    assert len(alerts) == 1                          # created+modified events merged


def test_auto_quarantine_policy(make_monitor, watched):
    m, alerts, _, vault = make_monitor(watched, auto=True)
    p = watched / "sous" / "dossier" / "malware.exe"
    p.parent.mkdir(parents=True)
    p.write_bytes(EICAR)
    assert wait_for(lambda: alerts)
    assert alerts[0].action == "quarantined"
    assert not p.exists()
    items = vault.items()
    assert len(items) == 1 and items[0].original_path == str(p.resolve())
    assert m.stats.quarantined == 1


def test_clean_files_scanned_without_alert(make_monitor, watched):
    m, alerts, scanned, _ = make_monitor(watched, auto=True)
    for i in range(5):
        (watched / f"doc{i}.txt").write_text("normal")
    assert wait_for(lambda: m.stats.scanned >= 5)
    assert alerts == [] and all(r.verdict == Verdict.CLEAN for r in scanned)
    assert all((watched / f"doc{i}.txt").exists() for i in range(5))


def test_modified_file_rescanned(make_monitor, watched):
    m, alerts, _, _ = make_monitor(watched)
    p = watched / "script.bat"
    p.write_text("echo bonjour")
    assert wait_for(lambda: m.stats.scanned >= 1)
    assert alerts == []
    p.write_bytes(EICAR)
    assert wait_for(lambda: alerts)


def test_browser_download_rename(make_monitor, watched):
    m, alerts, scanned, _ = make_monitor(watched)
    part = watched / "setup.exe.crdownload"
    part.write_bytes(EICAR[:30])
    time.sleep(0.3)
    with open(part, "ab") as f:
        f.write(EICAR[30:])
    part.rename(watched / "setup.exe")
    assert wait_for(lambda: alerts)
    assert all(not r.path.endswith(".crdownload") for r in scanned)
    assert Path(alerts[0].result.path).name == "setup.exe"


def test_waits_for_file_to_settle(make_monitor, watched):
    m, alerts, scanned, _ = make_monitor(watched)
    p = watched / "lent.bin"
    with open(p, "wb") as f:
        for i in range(6):                 # still being written for ~0.6 s
            f.write(b"x" * 1000)
            f.flush()
            time.sleep(0.1)
    assert wait_for(lambda: m.stats.scanned >= 1)
    time.sleep(0.6)
    assert m.stats.scanned == 1            # scanned once, after writing finished


def test_yara_suspicious_never_auto_quarantined(clamd_server, tmp_path, watched):
    yara = YaraEngine([app_dir() / "engines" / "yara-rules"])
    yara.load()
    alerts = []
    vault = QuarantineVault(tmp_path / "vault")
    m = RealtimeMonitor(clamd_server, [watched], vault=vault,
                        policy=RealtimePolicy(auto_quarantine=True, settle_seconds=0.3),
                        extra_detectors=[yara.as_detector()], on_alert=alerts.append)
    m.start()
    try:
        p = watched / "HOW_TO_DECRYPT.txt"
        p.write_text("All your files are encrypted. Send bitcoin for the decryption key. "
                     "Contact abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion")
        assert wait_for(lambda: alerts)
        assert alerts[0].result.verdict == Verdict.SUSPICIOUS and alerts[0].action == "alert"
        assert p.exists() and vault.items() == []
    finally:
        m.stop()


def test_vault_inside_watched_folder_ignored(clamd_server, watched):
    alerts = []
    vault = QuarantineVault(watched / ".doubaj-vault")
    m = RealtimeMonitor(clamd_server, [watched], vault=vault,
                        policy=RealtimePolicy(auto_quarantine=True, settle_seconds=0.3),
                        on_alert=alerts.append)
    m.start()
    try:
        (watched / "a.com").write_bytes(EICAR)
        assert wait_for(lambda: alerts)
        time.sleep(1.0)
        assert len(alerts) == 1 and m.stats.scanned == 1
    finally:
        m.stop()


def test_exclusions(make_monitor, watched):
    ex = watched / "projets"
    ex.mkdir()
    m, alerts, _, _ = make_monitor(watched)
    m.policy.exclusions = [str(ex)]
    (ex / "eicar.com").write_bytes(EICAR)
    (watched / "eicar2.com").write_bytes(EICAR)
    assert wait_for(lambda: alerts)
    time.sleep(0.8)
    assert [Path(a.result.path).name for a in alerts] == ["eicar2.com"]


def test_engine_failure_does_not_stop_protection(watched):
    calls = []

    class Flaky:
        name = "flaky"
        def scan_file(self, p):
            calls.append(p)
            if len(calls) == 1:
                raise RuntimeError("moteur planté")
            from doubaj.core.models import FileResult
            return FileResult(p, Verdict.CLEAN)
    m = RealtimeMonitor(Flaky(), [watched], policy=RealtimePolicy(settle_seconds=0.2))
    m.start()
    try:
        (watched / "1.txt").write_text("a")
        assert wait_for(lambda: m.stats.errors == 1)
        (watched / "2.txt").write_text("b")
        assert wait_for(lambda: m.stats.scanned == 1)
        assert m.running
    finally:
        m.stop()


def test_temp_file_deleted_before_scan(make_monitor, watched):
    m, alerts, _, _ = make_monitor(watched)
    p = watched / "~tmp123.dat"
    p.write_text("x")
    p.unlink()
    time.sleep(1.0)
    assert m.running and alerts == [] and m.stats.errors == 0


def test_start_stop_cleanly(clamd_server, watched, tmp_path):
    m = RealtimeMonitor(clamd_server, [watched])
    m.start()
    assert m.running
    m.stop()
    assert not m.running
    with pytest.raises(RuntimeError):
        RealtimeMonitor(clamd_server, [tmp_path / "absent"]).start()


def test_burst_of_files(make_monitor, watched):
    m, alerts, _, _ = make_monitor(watched, auto=True)
    for i in range(100):
        (watched / f"f{i}.txt").write_text(str(i))
    for i in range(3):
        (watched / f"bad{i}.exe").write_bytes(EICAR)
    assert wait_for(lambda: m.stats.scanned >= 103, timeout=30), m.stats
    assert wait_for(lambda: len(alerts) == 3)
    assert all(a.action == "quarantined" for a in alerts)
    assert len(list(watched.glob("f*.txt"))) == 100
