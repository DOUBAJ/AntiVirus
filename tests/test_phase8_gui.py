"""Phase 8: GUI + services, driven end-to-end with the real engine (Qt offscreen).

Set DOUBAJ_SCREENSHOT_DIR to save screenshots of every page in French and Arabic.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
PySide6 = pytest.importorskip("PySide6")
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from doubaj.core.config import AppPaths, Settings  # noqa: E402
from doubaj.core.models import ScanType, Verdict  # noqa: E402
from doubaj.core.services import AppService  # noqa: E402
from doubaj.interface import i18n, pages, widgets  # noqa: E402
from doubaj.interface.main_window import PAGE_CLASSES, MainWindow  # noqa: E402
from doubaj.scanner.clamd_manager import ClamdManager  # noqa: E402
from tests.conftest import CLAMD, requires_clamd  # noqa: E402
from tests.eicar import EICAR  # noqa: E402
from tests.test_phase6_usb import FolderDrives  # noqa: E402

pytestmark = requires_clamd
SHOTS = os.environ.get("DOUBAJ_SCREENSHOT_DIR")


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def pump(app, cond=lambda: False, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.02)
    return cond()


@pytest.fixture
def svc(tmp_path, clamd_server):
    s = Settings(clamd_port=clamd_server.port, language="fr")
    prov = FolderDrives()
    service = AppService(AppPaths(tmp_path / "data"), s, usb_provider=prov)
    service._test_drives = prov
    yield service
    service.shutdown()


@pytest.fixture
def win(app, svc, monkeypatch):
    asked = []

    def fake_ask(parent, text):
        asked.append(text)
        return fake_ask.answer
    fake_ask.answer = True
    monkeypatch.setattr(widgets, "ask", fake_ask)
    monkeypatch.setattr(widgets, "info", lambda *a: asked.append(a[1]))
    w = MainWindow(svc, start_watchers=False)
    w.asked = asked
    w.fake_ask = fake_ask
    w.refresh_engine_status(sync=True)
    w.resize(1280, 820)
    w.show()
    pump(app, timeout=0.2)
    yield w
    w.close()
    i18n.set_language("fr")


def shot(app, w, name):
    if SHOTS:
        Path(SHOTS).mkdir(parents=True, exist_ok=True)
        pump(app, timeout=0.3)
        w.grab().save(str(Path(SHOTS) / f"{name}.png"))


def run_scan(app, w, folder):
    sp = w.page(pages.ScanPage)
    w.go(pages.ScanPage)
    sp.set_custom([str(folder)])
    sp.mode_buttons[ScanType.CUSTOM].click()
    assert pump(app, lambda: not sp.running() and sp.job is not None and sp.job.state != "running", 30)
    pump(app, timeout=0.2)
    return sp


def make_folder(tmp_path, n_clean=12):
    f = tmp_path / "Téléchargements"
    f.mkdir()
    for i in range(n_clean):
        (f / f"doc{i}.txt").write_text("normal " * 30)
    (f / "facture.pdf.exe").write_bytes(EICAR)
    (f / "LISEZ_MOI_RANCON.txt").write_text(
        "All your files are encrypted. Send bitcoin to get the decryption key. "
        "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion")
    return f


# ------------------------------------------------------------------ services
def test_service_engine_status(svc):
    st = svc.engine_status()
    assert st.available and st.backend == "clamd" and st.version.startswith("ClamAV")
    assert st.yara_rules == 5


def test_clamd_manager_starts_real_daemon(tmp_path, clamav_db):
    from tests.conftest import _free_port
    port = _free_port()
    mgr = ClamdManager(Path(CLAMD), clamav_db, tmp_path / "clamd", port=port)
    try:
        b = mgr.ensure_running(timeout=120)
        f = tmp_path / "e.com"
        f.write_bytes(EICAR)
        assert b.scan_file(str(f)).verdict == Verdict.INFECTED
    finally:
        mgr.stop()
    assert not mgr.backend.ping()


def test_clamd_manager_without_database(tmp_path):
    (tmp_path / "db").mkdir()
    mgr = ClamdManager(Path(CLAMD), tmp_path / "db", tmp_path / "w", port=1)
    with pytest.raises(RuntimeError, match="absente"):
        mgr.ensure_running(timeout=5)


# ------------------------------------------------------------------ GUI
def test_all_pages_open_fr_and_ar(app, win):
    for lang in ("fr", "ar"):
        if lang == "ar":
            win.set_language("ar")
            assert QApplication.instance().layoutDirection() == Qt.RightToLeft
            assert win.nav.item(0).text() == "الرئيسية"
        else:
            assert win.layoutDirection() == Qt.LeftToRight and win.nav.item(0).text() == "Accueil"
        for i, cls in enumerate(PAGE_CLASSES):
            win.nav.setCurrentRow(i)
            pump(app, timeout=0.05)
            assert isinstance(win.stack.currentWidget(), cls)
    win.set_language("fr")
    assert win.layoutDirection() == Qt.LeftToRight


def test_home_shows_real_engine_and_zero_counts(app, win):
    home = win.page(pages.HomePage)
    home.refresh()
    assert home.c_files.value.text() == "0" and home.c_threats.value.text() == "0"
    assert "ClamAV" in home.engine_lbl.text()
    assert home.cat_chart.data == [] and home.scan_chart.data == []   # no fake numbers


def test_scan_quarantine_restore_flow(app, win, svc, tmp_path):
    folder = make_folder(tmp_path)
    sp = run_scan(app, win, folder)
    assert sp.job.summary.state == "finished"
    assert sp.s_files.value.text() == "14" and sp.s_threats.value.text() == "2"
    assert sp.bar.value() == 100
    rows = {sp.table.item(r, 1).text(): sp.table.item(r, 5).text() for r in range(sp.table.rowCount())}
    assert rows[str(folder / "facture.pdf.exe")] == i18n.tr("confirmed")
    assert rows[str(folder / "LISEZ_MOI_RANCON.txt")] == i18n.tr("suspicious")
    assert len(win.notifications) == 1
    # quarantine the confirmed threat, user says NO first
    r = next(r for r in range(sp.table.rowCount()) if sp.table.item(r, 1).text().endswith(".exe"))
    sp.table.selectRow(r)
    win.fake_ask.answer = False
    sp.b_quar.click()
    assert (folder / "facture.pdf.exe").exists()
    win.fake_ask.answer = True
    sp.b_quar.click()
    assert not (folder / "facture.pdf.exe").exists()
    assert len(svc.vault.items()) == 1
    # history / home reflect real data
    home = win.page(pages.HomePage)
    home.refresh()
    assert home.c_files.value.text() == "14" and home.c_threats.value.text() == "2"
    assert home.c_quar.value.text() == "1"
    assert dict(home.cat_chart.data)  # chart now has real categories
    shot(app, win, "02_analyse_fr")
    # quarantine page: restore
    qp = win.page(pages.QuarantinePage)
    win.go(pages.QuarantinePage)
    assert qp.table.rowCount() == 1
    assert qp.table.item(0, 1).text() == str((folder / "facture.pdf.exe").resolve())
    shot(app, win, "05_quarantaine_fr")
    qp.table.selectRow(0)
    qp.b_restore.click()
    assert (folder / "facture.pdf.exe").read_bytes() == EICAR
    assert qp.table.rowCount() == 0
    statuses = {t["path"]: t["status"] for t in svc.db.threats()}
    assert statuses[str(folder / "facture.pdf.exe")] == "restored"
    # history page and exports
    hp = win.page(pages.HistoryPage)
    win.go(pages.HistoryPage)
    assert hp.t_scans.rowCount() == 1 and hp.t_threats.rowCount() == 2
    assert hp.t_actions.rowCount() >= 3
    shot(app, win, "06_historique_fr")
    files = hp.export_csv_to(tmp_path / "csv")
    assert len(files) == 5
    pdf = hp.export_pdf_to(tmp_path / "r.pdf")
    assert pdf.read_bytes().startswith(b"%PDF")


def test_false_positive_and_delete(app, win, svc, tmp_path):
    folder = make_folder(tmp_path, 2)
    sp = run_scan(app, win, folder)
    r = next(r for r in range(sp.table.rowCount()) if sp.table.item(r, 1).text().endswith(".txt"))
    sp.table.selectRow(r)
    sp.b_fp.click()
    st = {t["path"]: t["status"] for t in svc.db.threats()}
    assert st[str(folder / "LISEZ_MOI_RANCON.txt")] == "false_positive"
    assert (folder / "LISEZ_MOI_RANCON.txt").exists()
    r = next(r for r in range(sp.table.rowCount()) if sp.table.item(r, 1).text().endswith(".exe"))
    sp.table.selectRow(r)
    sp.b_quar.click()
    qp = win.page(pages.QuarantinePage)
    win.go(pages.QuarantinePage)
    qp.table.selectRow(0)
    win.fake_ask.answer = False
    qp.b_delete.click()
    assert len(svc.vault.items()) == 1
    win.fake_ask.answer = True
    qp.b_delete.click()
    assert svc.vault.items() == [] and not (folder / "facture.pdf.exe").exists()
    assert svc.db.threats("deleted")


def test_cancel_scan_from_gui(app, win, tmp_path):
    folder = tmp_path / "gros"
    folder.mkdir()
    for i in range(600):
        (folder / f"f{i}.txt").write_text("x")
    sp = win.page(pages.ScanPage)
    win.go(pages.ScanPage)
    sp.set_custom([str(folder)])
    sp.mode_buttons[ScanType.CUSTOM].click()
    assert pump(app, lambda: sp.job is not None and sp.job.summary.files_scanned > 5, 20)
    sp.b_pause.click()
    pump(app, timeout=0.3)
    assert sp.job.state == "paused" and sp.b_pause.text() == i18n.tr("resume")
    sp.b_cancel.click()
    assert pump(app, lambda: not sp.running(), 20)
    pump(app, timeout=0.2)
    assert sp.job.summary.state == "cancelled"
    assert sp.state_lbl.text().startswith(i18n.tr("state_cancelled"))
    assert all(b.isEnabled() for b in sp.mode_buttons.values())
    assert win.svc.db.scans()[0]["state"] == "cancelled"


def test_realtime_page_detects_and_notifies(app, win, svc, tmp_path):
    watched = tmp_path / "Downloads"
    watched.mkdir()
    rp = win.page(pages.RealtimePage)
    win.go(pages.RealtimePage)
    rp.folders.clear()
    rp.add_folder(str(watched))
    rp.auto.setChecked(True)
    rp.toggle.click()
    assert svc.realtime is not None and svc.realtime.running
    assert rp.state.value.text() == i18n.tr("on")
    (watched / "virus.com").write_bytes(EICAR)
    assert pump(app, lambda: rp.events.rowCount() == 1, 15)
    assert not (watched / "virus.com").exists()               # auto policy: confirmed threat isolated
    assert win.notifications and win.notifications[-1][0] == i18n.tr("alert_title")
    assert svc.db.threats("quarantined")
    shot(app, win, "03_temps_reel_fr")
    rp.toggle.click()
    assert svc.realtime is None


def test_usb_page_detects_and_scans(app, win, svc, tmp_path):
    usb = win.page(pages.UsbPage)
    svc.start_usb(on_inserted=usb.bridge.inserted.emit, on_removed=usb.bridge.removed.emit)
    svc.usb.interval = 0.1
    key = tmp_path / "E"
    key.mkdir()
    (key / "photo.jpg").write_bytes(os.urandom(500))
    (key / "jeu.exe").write_bytes(EICAR)
    svc._test_drives.plug(key, "KINGSTON", 16 * 1024 ** 3)
    win.go(pages.UsbPage)
    assert pump(app, lambda: any("KINGSTON" in t for t, m in [(n[1], n) for n in win.notifications]), 10)
    usb.refresh()
    usb.scan(svc.usb.drives[0])
    assert pump(app, lambda: usb.last_summary is not None, 20)
    assert usb.last_summary.files_scanned == 2 and len(usb.last_summary.threats) == 1
    assert usb.table.rowCount() == 1 and (key / "jeu.exe").exists()
    shot(app, win, "04_usb_fr")


def test_settings_save_and_language_switch(app, win, svc):
    sp = win.page(pages.SettingsPage)
    win.go(pages.SettingsPage)
    sp.max_size.setValue(321)
    sp.excl.setPlainText("C:/Jeux\n\n")
    sp.lang.setCurrentIndex(1)
    sp.b_save.click()
    pump(app, timeout=0.2)
    s2 = Settings.load(svc.paths.settings_file)
    assert s2.max_file_size_mb == 321 and s2.exclusions == ["C:/Jeux"] and s2.language == "ar"
    assert win.layoutDirection() == Qt.RightToLeft
    assert isinstance(win.stack.currentWidget(), pages.SettingsPage)


def test_update_page_reports_failure_honestly(app, win, svc):
    up = win.page(pages.UpdatePage)
    win.go(pages.UpdatePage)
    up.url.setText("http://pas-https.example/rules")
    up.b_yara.click()
    assert pump(app, lambda: "HTTPS" in up.log.toPlainText(), 10)
    assert svc.db.updates()[0]["success"] == 0


def test_screenshots_all_pages(app, win, tmp_path):
    if not SHOTS:
        pytest.skip("DOUBAJ_SCREENSHOT_DIR non défini")
    folder = make_folder(tmp_path, 40)
    run_scan(app, win, folder)
    names = ["01_accueil", "02_analyse", "03_temps_reel", "04_usb", "05_quarantaine", "06_historique",
             "07_mise_a_jour", "08_parametres", "09_a_propos"]
    for lang in ("fr", "ar"):
        win.set_language(lang)
        for i, n in enumerate(names):
            win.nav.setCurrentRow(i)
            shot(app, win, f"{n}_{lang}")
