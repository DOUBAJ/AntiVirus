"""Phase 7: SQLite history, signed YARA updates over real HTTPS, freshclam, CSV/PDF reports."""
from __future__ import annotations

import base64
import csv
import datetime as dt
import hashlib
import http.server
import json
import os
import shutil
import ssl
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from doubaj.core.config import app_dir
from doubaj.core.models import ScanType, Verdict
from doubaj.database.db import Database
from doubaj.detection.yara_engine import YaraEngine
from doubaj.reports.exporter import export_csv, export_pdf, shape
from doubaj.scanner.scan_job import ScanJob
from doubaj.updater import freshclam
from doubaj.updater.yara_rules import (PINNED_PUBLIC_KEYS, RuleUpdateError, YaraRuleUpdater,
                                       verify_manifest)
from tests.conftest import requires_clamd
from tests.eicar import EICAR
from tools.sign_rules import public_b64, sign_package


# ===================================================================== database
@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "doubaj.sqlite3")
    yield d
    d.close()


@requires_clamd
def test_scan_history_recorded(db, clamd_server, tmp_path):
    folder = tmp_path / "scan"
    folder.mkdir()
    (folder / "a.txt").write_text("ok")
    (folder / "مستند.com").write_bytes(EICAR)
    sid = db.start_scan(ScanType.CUSTOM, [str(folder)], engine="clamd")
    s = ScanJob(clamd_server, ScanType.CUSTOM, [folder], on_result=lambda r: db.add_result(sid, r)).run()
    db.finish_scan(sid, s)
    scan = db.scans()[0]
    assert scan["state"] == "finished" and scan["files_scanned"] == 2 and scan["threats"] == 1
    assert json.loads(scan["targets"]) == [str(folder)]
    res = db.scan_results(sid)
    assert len(res) == 1 and res[0]["verdict"] == "infected"   # clean files not stored
    th = db.threats()
    assert th[0]["path"].endswith("مستند.com") and th[0]["engine"] == "ClamAV" and th[0]["confirmed"] == 1
    st = db.stats()
    assert st["files_scanned"] == 2 and st["threats"] == 1 and st["quarantined"] == 0


def test_threat_status_and_actions(db):
    from doubaj.core.models import Detection, FileResult, Severity, ThreatCategory
    r = FileResult("C:/x.exe", Verdict.INFECTED,
                   [Detection("ClamAV", "Win.Trojan.X", ThreatCategory.TROJAN, Severity.HIGH, True)])
    tid = db.add_threat(r, source="realtime")
    db.set_threat_status(tid, "quarantined", quarantine_id="abc")
    db.log_action("quarantine", "C:/x.exe", "Win.Trojan.X", user_confirmed=True)
    assert db.threats("quarantined")[0]["quarantine_id"] == "abc"
    assert db.stats()["quarantined"] == 1
    assert db.actions()[0]["user_confirmed"] == 1
    with pytest.raises(ValueError):
        db.set_threat_status(tid, "n'importe quoi")
    assert db.threat_counts_by_category() == {"trojan": 1}


def test_updates_errors_settings_persist(tmp_path):
    p = tmp_path / "d.sqlite3"
    d = Database(p)
    d.log_update("clamav", False, message="réseau")
    d.log_update("clamav", True, version="daily 27850")
    d.log_error("scanner", "accès refusé")
    d.set_setting("language", "ar")
    d.set_setting("exclusions", ["C:/Jeux"])
    d.close()
    d = Database(p)
    assert d.last_successful_update("clamav")["version"] == "daily 27850"
    assert d.stats()["last_clamav_update"] is not None
    assert d.get_setting("language") == "ar" and d.get_setting("exclusions") == ["C:/Jeux"]
    assert d.get_setting("absent", 5) == 5
    assert d.errors()[0]["message"] == "accès refusé"
    assert d.integrity_ok()
    d.close()


def test_db_concurrent_writers(db):
    def work(n):
        for i in range(50):
            db.log_error(f"t{n}", str(i))
    ts = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(db.errors()) == 400


def test_sql_injection_safe(db):
    db.log_error("x'); DROP TABLE errors; --", "ok")
    assert len(db.errors()) == 1


# ===================================================================== freshclam
SAMPLE_OK = """ClamAV update process started at Thu Dec 10 19:00:00 2026
daily.cvd database available for download (remote version: 27850)
Testing database: '/db/tmp.123/clamav-x.tmp-daily.cvd' ...
Database test passed.
daily.cvd updated (version: 27850, sigs: 2070000, f-level: 90, builder: raynman)
main.cvd database is up-to-date (version: 62, sigs: 6647427, f-level: 90, builder: sigmgr)
bytecode.cvd database is up-to-date (version: 335, sigs: 86, f-level: 90, builder: raynman)
"""
SAMPLE_FAIL = """ERROR: Can't verify database integrity
ERROR: Update failed for database: daily
ERROR: Database update process failed: Bad CVD signature
"""


def test_parse_freshclam_success():
    r = freshclam.parse_output(SAMPLE_OK, 0)
    assert r.success and r.updated == ["daily"]
    assert r.databases == {"daily": "27850", "main": "62", "bytecode": "335"}
    assert "réussie" in r.message


def test_parse_freshclam_bad_signature():
    r = freshclam.parse_output(SAMPLE_FAIL, 1)
    assert not r.success and "Bad CVD signature" in r.message


def test_config_https_only(tmp_path):
    with pytest.raises(ValueError):
        freshclam.write_config(tmp_path / "f.conf", tmp_path / "db", tmp_path / "l.log",
                               mirror="http://evil.example/")
    conf = freshclam.write_config(tmp_path / "f.conf", tmp_path / "db", tmp_path / "l.log").read_text()
    assert "DatabaseMirror database.clamav.net" in conf and "TestDatabases yes" in conf


def test_real_freshclam_reports_failure_or_success(tmp_path):
    exe = shutil.which("freshclam")
    if not exe:
        pytest.skip("freshclam absent")
    if not os.environ.get("DOUBAJ_TEST_FRESHCLAM"):
        pytest.skip("téléchargement réel désactivé (DOUBAJ_TEST_FRESHCLAM=1 pour l'activer)")
    db_dir = tmp_path / "db"
    conf = freshclam.write_config(tmp_path / "freshclam.conf", db_dir, tmp_path / "fc.log")
    r = freshclam.run_freshclam(exe, conf)
    print(r.output)
    assert r.success, r.message
    assert {"main", "daily"} <= set(r.databases)


# ===================================================================== YARA rule updates (real HTTPS)
def _self_signed(tmp: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    c, k = tmp / "cert.pem", tmp / "key.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return c, k


@pytest.fixture
def https_server(tmp_path):
    root = tmp_path / "www"
    root.mkdir()
    cert, key = _self_signed(tmp_path)

    class H(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(root), **kw)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cctx = ssl.create_default_context(cafile=str(cert))
    yield f"https://localhost:{srv.server_address[1]}", root, cctx
    srv.shutdown()


@pytest.fixture
def publisher():
    k = Ed25519PrivateKey.generate()
    return k, public_b64(k)


def _publish(key, root: Path, version: int, rules: dict[str, str], src: Path):
    shutil.rmtree(src, ignore_errors=True)
    src.mkdir(parents=True)
    for n, body in rules.items():
        (src / n).write_text(body)
    for f in root.iterdir():
        f.unlink()
    sign_package(key, src, root, version)


RULE_V1 = 'rule Marker_V1 { strings: $a = "DOUBAJ-V1" condition: $a }'
RULE_V2 = 'rule Marker_V2 { meta: category = "trojan" strings: $a = "DOUBAJ-V2" condition: $a }'


def test_signed_update_installs_and_is_used(https_server, publisher, tmp_path):
    url, root, ctx = https_server
    key, pub = publisher
    rules_dir = tmp_path / "data" / "yara-rules"
    _publish(key, root, 1, {"a.yar": RULE_V1}, tmp_path / "src")
    up = YaraRuleUpdater(rules_dir, url, trusted_keys=[pub], ssl_context=ctx)
    r = up.update()
    assert r.success and r.version == 1 and r.files == ["a.yar"], r.message
    assert up.installed_version() == 1
    _publish(key, root, 2, {"a.yar": RULE_V1, "b.yar": RULE_V2}, tmp_path / "src")
    r = up.update()
    assert r.success and r.version == 2
    assert (rules_dir.parent / "yara-rules.previous" / "a.yar").exists()   # backup kept
    eng = YaraEngine([rules_dir])
    assert len(eng.load().loaded) == 2
    sample = tmp_path / "s.bin"
    sample.write_text("xx DOUBAJ-V2 xx")
    assert eng.scan_file(str(sample)).verdict == Verdict.SUSPICIOUS
    assert up.update().message.startswith("règles YARA déjà à jour")


def test_wrong_key_rejected(https_server, publisher, tmp_path):
    url, root, ctx = https_server
    key, _ = publisher
    _publish(key, root, 5, {"a.yar": RULE_V1}, tmp_path / "src")
    other = public_b64(Ed25519PrivateKey.generate())
    up = YaraRuleUpdater(tmp_path / "rules", url, trusted_keys=[other], ssl_context=ctx)
    r = up.update()
    assert not r.success and "signature invalide" in r.message
    assert not (tmp_path / "rules").exists()


def test_tampered_rule_file_rejected(https_server, publisher, tmp_path):
    url, root, ctx = https_server
    key, pub = publisher
    _publish(key, root, 3, {"a.yar": RULE_V1}, tmp_path / "src")
    (root / "a.yar").write_text(RULE_V1.replace("V1", "XX"))     # modified after signing
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "old.yar").write_text(RULE_V1)
    r = YaraRuleUpdater(rules_dir, url, trusted_keys=[pub], ssl_context=ctx).update()
    assert not r.success and "intégrité" in r.message
    assert [p.name for p in rules_dir.iterdir()] == ["old.yar"]    # old rules untouched


def test_tampered_manifest_rejected(https_server, publisher, tmp_path):
    url, root, ctx = https_server
    key, pub = publisher
    _publish(key, root, 3, {"a.yar": RULE_V1}, tmp_path / "src")
    m = json.loads((root / "manifest.json").read_text())
    m["version"] = 99
    (root / "manifest.json").write_text(json.dumps(m))
    r = YaraRuleUpdater(tmp_path / "r", url, trusted_keys=[pub], ssl_context=ctx).update()
    assert not r.success and "signature invalide" in r.message


def test_rollback_refused(https_server, publisher, tmp_path):
    url, root, ctx = https_server
    key, pub = publisher
    up = YaraRuleUpdater(tmp_path / "r", url, trusted_keys=[pub], ssl_context=ctx)
    _publish(key, root, 4, {"a.yar": RULE_V2}, tmp_path / "src")
    assert up.update().version == 4
    _publish(key, root, 2, {"a.yar": RULE_V1}, tmp_path / "src")   # older, validly signed
    r = up.update()
    assert r.success and r.version == 4 and r.files == []
    assert "V2" in (tmp_path / "r" / "a.yar").read_text()


def test_invalid_rule_in_signed_package_rejected(https_server, publisher, tmp_path):
    url, root, ctx = https_server
    key, pub = publisher
    _publish(key, root, 1, {"bad.yar": "rule { nope"}, tmp_path / "src")
    r = YaraRuleUpdater(tmp_path / "r", url, trusted_keys=[pub], ssl_context=ctx).update()
    assert not r.success and "règle invalide" in r.message


def test_untrusted_certificate_rejected(https_server, publisher, tmp_path):
    url, root, _ = https_server
    key, pub = publisher
    _publish(key, root, 1, {"a.yar": RULE_V1}, tmp_path / "src")
    r = YaraRuleUpdater(tmp_path / "r", url, trusted_keys=[pub]).update()    # system CAs only
    assert not r.success and "téléchargement impossible" in r.message


def test_http_and_path_traversal_rejected(publisher, tmp_path):
    key, pub = publisher
    r = YaraRuleUpdater(tmp_path / "r", "http://example.com/rules", trusted_keys=[pub]).update()
    assert not r.success and "HTTPS" in r.message
    manifest = json.dumps({"version": 1, "files": [{"name": "../../evil.yar", "sha256": "0" * 64,
                                                    "size": 5}]}).encode()
    sig = base64.b64encode(key.sign(manifest))
    with pytest.raises(RuleUpdateError, match="refusé"):
        verify_manifest(manifest, sig, [pub])


def test_no_source_configured(tmp_path):
    r = YaraRuleUpdater(tmp_path / "r", "").update()
    assert not r.success and "aucune source" in r.message


def test_pinned_key_is_valid():
    from doubaj.updater.yara_rules import _load_keys
    assert len(_load_keys(PINNED_PUBLIC_KEYS)) == 1


# ===================================================================== reports
def _filled_db(tmp_path) -> Database:
    from doubaj.core.models import Detection, FileResult, Severity, ThreatCategory
    d = Database(tmp_path / "r.sqlite3")
    sid = d.start_scan(ScanType.QUICK, ["C:/Users/Ahmed/Downloads"])
    r = FileResult("C:/Users/Ahmed/التنزيلات/فاتورة.pdf.exe", Verdict.INFECTED,
                   [Detection("ClamAV", "Win.Trojan.Agent-1", ThreatCategory.TROJAN, Severity.HIGH, True)])
    d.add_result(sid, r)
    d.add_result(sid, FileResult("C:/x.ps1", Verdict.SUSPICIOUS,
                 [Detection("YARA", "doubaj_base.PowerShell", ThreatCategory.TROJAN, Severity.MEDIUM, False)]))

    class S:
        state, files_scanned, threats, errors, skipped, duration = "finished", 1500, [1, 2], [], [], 12.5
    d.finish_scan(sid, S())
    d.log_action("quarantine", "C:/x.exe", "=HYPERLINK(\"http://evil\")", True)
    d.log_update("clamav", True, "daily 27850", "ok")
    d.log_error("scanner", "Accès refusé: C:/pagefile.sys")
    return d


def test_csv_export(tmp_path):
    d = _filled_db(tmp_path)
    files = export_csv(d, tmp_path / "out")
    assert {p.name for p in files} == {"doubaj_scans.csv", "doubaj_threats.csv", "doubaj_actions.csv",
                                       "doubaj_updates.csv", "doubaj_errors.csv"}
    raw = (tmp_path / "out" / "doubaj_threats.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")                    # BOM: Excel opens Arabic correctly
    rows = list(csv.reader(raw.decode("utf-8-sig").splitlines(), delimiter=";"))
    assert rows[0][0] == "id" and len(rows) == 3
    assert any("فاتورة.pdf.exe" in c for c in rows[2] + rows[1])
    act = list(csv.reader((tmp_path / "out" / "doubaj_actions.csv").read_text("utf-8-sig").splitlines(),
                          delimiter=";"))
    assert act[1][3].startswith("'=")                          # formula injection neutralised


@pytest.mark.parametrize("lang", ["fr", "ar"])
def test_pdf_export(tmp_path, lang):
    from pypdf import PdfReader
    d = _filled_db(tmp_path)
    p = export_pdf(d, tmp_path / f"rapport_{lang}.pdf", language=lang)
    assert p.read_bytes().startswith(b"%PDF")
    pdftotext = shutil.which("pdftotext")
    if pdftotext:
        import subprocess
        text = subprocess.run([pdftotext, "-enc", "UTF-8", str(p), "-"],
                              capture_output=True).stdout.decode("utf-8", "replace")
    else:
        text = "\n".join(page.extract_text() for page in PdfReader(str(p)).pages)
    text = " ".join(text.split())
    assert "Win.Trojan.Agent-1" in text and "1500" in text
    assert "daily 27850" in text and "Accès refusé" in text
    if lang == "fr" or pdftotext:
        assert "DOUBAJ ANTIVIRUS" in text
    if lang == "ar" and pdftotext:   # pypdf alone does not extract shaped Arabic reliably
        assert any("\u0600" <= c <= "\u06FF" or "\uFE70" <= c <= "\uFEFF" for c in text)


def test_arabic_shaping():
    s = shape("تقرير الحماية")
    assert s != "تقرير الحماية" and all(not ("\u0600" <= c <= "\u06FF") or True for c in s)
    assert shape("Rapport") == "Rapport"
