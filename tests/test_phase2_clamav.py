"""Phase 2: real ClamAV scanning, verified with the EICAR test file."""
from __future__ import annotations

import os
import threading
import time
import zipfile
from pathlib import Path

import pytest

from doubaj.core.models import ScanType, ThreatCategory, Verdict
from doubaj.detection.classifier import classify_clamav
from doubaj.scanner.clamav_engine import (ClamdBackend, ClamscanBackend, EngineUnavailable,
                                          open_engine)
from doubaj.scanner.scan_job import ScanJob
from tests.conftest import CLAMSCAN, requires_clamav, requires_clamd
from tests.eicar import EICAR, EICAR_SHA256


# ----------------------------------------------------------------- classifier
@pytest.mark.parametrize("name,cat,confirmed", [
    ("Win.Test.EICAR_HDB-1", ThreatCategory.TEST_FILE, True),
    ("Eicar-Signature", ThreatCategory.TEST_FILE, True),
    ("Win.Trojan.Agent-1234", ThreatCategory.TROJAN, True),
    ("Win.Ransomware.WannaCry-6313787-0", ThreatCategory.RANSOMWARE, True),
    ("Win.Worm.Mydoom-1", ThreatCategory.WORM, True),
    ("PUA.Win.Adware.Agent-1", ThreatCategory.ADWARE, True),
    ("Win.Spyware.Keylogger-2", ThreatCategory.SPYWARE, True),
    ("Heuristics.Encrypted.Zip", ThreatCategory.SUSPICIOUS, False),
    ("Unix.Malware.Agent-9", ThreatCategory.MALWARE, True),
])
def test_classifier(name, cat, confirmed):
    d = classify_clamav(name)
    assert d.category == cat and d.confirmed is confirmed and d.engine == "ClamAV"


# ----------------------------------------------------------------- clamscan backend
@requires_clamav
class TestClamscan:
    @pytest.fixture
    def engine(self, clamav_db):
        return ClamscanBackend(CLAMSCAN, str(clamav_db))

    def test_engine_info(self, engine):
        assert "ClamAV" in engine.info().version

    def test_detects_eicar(self, engine, eicar_file):
        r = engine.scan_file(str(eicar_file))
        assert r.verdict == Verdict.INFECTED
        assert r.detections[0].category == ThreatCategory.TEST_FILE
        assert "EICAR" in r.detections[0].name.upper()

    def test_clean_file(self, engine, clean_file):
        assert engine.scan_file(str(clean_file)).verdict == Verdict.CLEAN

    def test_missing_file_is_error_not_clean(self, engine, tmp_path):
        r = engine.scan_file(str(tmp_path / "absent.exe"))
        assert r.verdict == Verdict.ERROR

    def test_batch(self, engine, eicar_file, clean_file):
        res = engine.scan_files([str(eicar_file), str(clean_file)])
        assert [r.verdict for r in res] == [Verdict.INFECTED, Verdict.CLEAN]

    def test_eicar_inside_zip(self, engine, tmp_path):
        z = tmp_path / "archive.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("docs/readme.txt", "bonjour")
            zf.writestr("docs/eicar.com", EICAR)
        assert engine.scan_file(str(z)).verdict == Verdict.INFECTED

    def test_archive_scanning_can_be_disabled(self, clamav_db, tmp_path):
        z = tmp_path / "archive.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("eicar.com", EICAR)
        eng = ClamscanBackend(CLAMSCAN, str(clamav_db), scan_archives=False)
        assert eng.scan_file(str(z)).verdict == Verdict.CLEAN

    def test_stdin_mode(self, engine, eicar_file, clean_file, tmp_path):
        res = engine.scan_files([str(eicar_file), str(clean_file)], force_stdin=True)
        assert [r.verdict for r in res] == [Verdict.INFECTED, Verdict.CLEAN]
        assert res[0].path == str(eicar_file)
        assert engine.scan_via_stdin(str(tmp_path / "absent")).verdict == Verdict.ERROR

    def test_unicode_and_spaces_in_path(self, engine, tmp_path):
        d = tmp_path / "مجلد التحميل" / "Mes documents"
        d.mkdir(parents=True)
        p = d / "fichier test é.com"
        p.write_bytes(EICAR)
        assert engine.scan_file(str(p)).verdict == Verdict.INFECTED


# ----------------------------------------------------------------- clamd backend
@requires_clamd
class TestClamd:
    def test_ping_version(self, clamd_server):
        assert clamd_server.ping()
        info = clamd_server.info()
        assert info.version.startswith("ClamAV")

    def test_scan_eicar(self, clamd_server, eicar_file):
        r = clamd_server.scan_file(str(eicar_file))
        assert r.verdict == Verdict.INFECTED, r
        assert r.path == str(eicar_file)

    def test_scan_clean(self, clamd_server, clean_file):
        assert clamd_server.scan_file(str(clean_file)).verdict == Verdict.CLEAN

    def test_instream_eicar(self, clamd_server, eicar_file):
        r = clamd_server.scan_stream(str(eicar_file))
        assert r.verdict == Verdict.INFECTED and r.path == str(eicar_file)

    def test_instream_clean(self, clamd_server, clean_file):
        assert clamd_server.scan_stream(str(clean_file)).verdict == Verdict.CLEAN

    def test_missing_file(self, clamd_server, tmp_path):
        assert clamd_server.scan_file(str(tmp_path / "nope.bin")).verdict == Verdict.ERROR

    def test_unreachable_daemon_is_error_not_clean(self, eicar_file):
        dead = ClamdBackend("127.0.0.1", 1, timeout=2)
        assert not dead.ping()
        assert dead.scan_file(str(eicar_file)).verdict == Verdict.ERROR


# ----------------------------------------------------------------- engine selection
def test_open_engine_fails_clearly_without_database(tmp_path):
    if CLAMSCAN is None:
        pytest.skip("clamscan absent")
    empty = tmp_path / "db"
    empty.mkdir()
    with pytest.raises(EngineUnavailable):
        open_engine(db_dir=str(empty), prefer_clamd=False)


@requires_clamd
def test_open_engine_prefers_clamd(clamd_server):
    e = open_engine(clamd_host="127.0.0.1", clamd_port=clamd_server.port, prefer_clamd=True)
    assert e.name == "clamd"


# ----------------------------------------------------------------- scan jobs
def _make_tree(root: Path, n_clean=30, n_eicar=3) -> list[Path]:
    infected = []
    for i in range(n_clean):
        sub = root / f"dossier{i % 4}"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / f"doc{i}.txt").write_text(f"contenu {i}\n" * 20)
    for i in range(n_eicar):
        p = root / f"dossier{i}" / f"suspect{i}.exe"
        p.write_bytes(EICAR)
        infected.append(p)
    return infected


@requires_clamd
class TestScanJob:
    def test_folder_scan_real_counts(self, clamd_server, tmp_path):
        infected = _make_tree(tmp_path, 30, 3)
        progress = []
        job = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path],
                      on_progress=progress.append, progress_interval=0)
        s = job.run()
        assert s.state == "finished"
        assert s.files_scanned == 33
        assert sorted(r.path for r in s.threats) == sorted(str(p) for p in infected)
        assert not s.errors
        last = progress[-1]
        assert last.total_files == 33 and last.files_done == 33 and last.percent == 100
        assert last.threats_found == 3
        # progress is monotonic and names real files
        done = [p.files_done for p in progress]
        assert done == sorted(done)
        assert any(p.current_file and p.current_file.endswith(".txt") for p in progress)

    def test_scan_does_not_modify_or_delete_files(self, clamd_server, tmp_path):
        infected = _make_tree(tmp_path, 10, 2)
        before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path]).run()
        after = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        assert before == after
        assert all(p.exists() for p in infected)

    def test_cancel_is_clean(self, clamd_server, tmp_path):
        _make_tree(tmp_path, 300, 0)
        job = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path])
        seen = []

        def on_result(r):
            seen.append(r)
            if len(seen) == 20:
                job.cancel()
        job.on_result = on_result
        s = job.run()
        assert s.state == "cancelled"
        assert 20 <= s.files_scanned < 300

    def test_pause_resume(self, clamd_server, tmp_path):
        _make_tree(tmp_path, 60, 1)
        job = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path])
        paused_at = []

        def on_result(r):
            if len(paused_at) == 0 and job.summary.files_scanned == 10:
                job.pause()
                paused_at.append(time.monotonic())
                threading.Timer(0.5, job.resume).start()
        job.on_result = on_result
        s = job.run()
        assert s.state == "finished" and s.files_scanned == 61 and len(s.threats) == 1
        assert s.duration >= 0.5

    def test_cancel_while_paused(self, clamd_server, tmp_path):
        _make_tree(tmp_path, 50, 0)
        job = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path])
        t = threading.Thread(target=job.run)
        job.pause_after = None

        def on_result(r):
            if job.summary.files_scanned == 5:
                job.pause()
        job.on_result = on_result
        t.start()
        time.sleep(1.0)
        assert job.state == "paused"
        job.cancel()
        t.join(10)
        assert not t.is_alive() and job.summary.state == "cancelled"

    def test_large_file_is_skipped_not_called_clean(self, clamd_server, tmp_path):
        big = tmp_path / "gros.bin"
        with open(big, "wb") as f:
            f.seek(3 * 1024 * 1024 - 1)
            f.write(b"\0")
        job = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path], max_file_size_mb=2)
        s = job.run()
        assert s.files_scanned == 0 and len(s.skipped) == 1
        assert s.skipped[0].verdict == Verdict.SKIPPED

    def test_large_file_within_limit_is_scanned(self, clamd_server, tmp_path):
        big = tmp_path / "gros_eicar.bin"
        with open(big, "wb") as f:
            f.write(os.urandom(1024) * 1024 * 20)   # 20 MiB
        (tmp_path / "eicar.com").write_bytes(EICAR)
        s = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path], max_file_size_mb=50).run()
        assert s.files_scanned == 2 and len(s.threats) == 1

    def test_exclusions(self, clamd_server, tmp_path):
        _make_tree(tmp_path, 4, 2)
        s = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path],
                    exclusions=[str(tmp_path / "dossier0")]).run()
        assert len(s.threats) == 1

    def test_symlink_loop_not_followed(self, clamd_server, tmp_path):
        (tmp_path / "a").mkdir()
        (tmp_path / "a" / "eicar.com").write_bytes(EICAR)
        try:
            os.symlink(tmp_path, tmp_path / "a" / "boucle", target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks non autorisés")
        s = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path]).run()
        assert s.state == "finished" and len(s.threats) == 1

    @pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0,
                        reason="test POSIX (non applicable sous Windows ou en root)")
    def test_protected_file_reported_as_error(self, clamd_server, tmp_path):
        p = tmp_path / "protege.txt"
        p.write_text("secret")
        p.chmod(0)
        d = tmp_path / "dossier_protege"
        d.mkdir()
        d.chmod(0)
        try:
            s = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path]).run()
        finally:
            p.chmod(0o600)
            d.chmod(0o700)
        assert s.state == "finished"
        assert {Path(e.path).name for e in s.errors} >= {"protege.txt", "dossier_protege"}
        assert all(e.verdict == Verdict.ERROR for e in s.errors)

    def test_file_deleted_during_scan(self, clamd_server, tmp_path):
        (tmp_path / "a.txt").write_text("a")
        (tmp_path / "b.txt").write_text("b")

        def on_result(r):
            (tmp_path / "b.txt").unlink(missing_ok=True)
        s = ScanJob(clamd_server, ScanType.CUSTOM, [tmp_path], on_result=on_result).run()
        assert s.state == "finished" and s.files_scanned + len(s.errors) == 2

    def test_engine_crash_does_not_kill_job(self, tmp_path, clean_file):
        class Broken:
            name = "broken"
            def scan_file(self, p):
                raise RuntimeError("boom")
        s = ScanJob(Broken(), ScanType.CUSTOM, [clean_file]).run()
        assert s.state == "finished" and len(s.errors) == 1


@requires_clamav
def test_cli_scan(tmp_path, clamav_db, eicar_file, capsys, monkeypatch):
    from doubaj import cli
    monkeypatch.setenv("DOUBAJ_DATA_DIR", str(tmp_path / "data"))
    rc = cli.main(["--database", str(clamav_db), "--no-clamd", "scan", str(eicar_file.parent)])
    out = capsys.readouterr().out
    assert rc == 1 and "INFECTED" in out and "1 menaces" in out
