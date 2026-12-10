"""GUI entry point:  python -m doubaj   (DOUBAJ_Antivirus.exe in the frozen build).

    DOUBAJ_Antivirus.exe --selftest RESULT.json
        Verifies the installed program without a window: the bundled ClamAV engine must
        detect the EICAR test file (with a one-signature test database), YARA rules must
        load, and the quarantine must isolate and restore the file. Used by the build
        pipeline on Windows and useful for support.
"""
from __future__ import annotations

import json
import sys


def selftest(out_path: str) -> int:
    import hashlib
    import tempfile
    from pathlib import Path

    from doubaj import APP_VERSION
    from doubaj.core.config import app_dir
    from doubaj.detection.yara_engine import YaraEngine
    from doubaj.quarantine.vault import QuarantineVault
    from doubaj.scanner.clamav_engine import EXE, ClamscanBackend, find_clamav_dir

    report: dict = {"version": APP_VERSION, "app_dir": str(app_dir()), "checks": {}}
    ok = True
    # EICAR assembled at runtime (see tests/eicar.py)
    eicar = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + "$H+H*").encode()
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        db = td / "db"
        db.mkdir()
        (db / "selftest.hdb").write_text(f"{hashlib.md5(eicar).hexdigest()}:68:Doubaj.SelfTest.EICAR\n")
        sample = td / "eicar_test.com"
        sample.write_bytes(eicar)
        bindir = find_clamav_dir("", app_dir())
        report["checks"]["clamav_dir"] = str(bindir)
        try:
            if bindir is None:
                raise RuntimeError("moteur ClamAV introuvable dans engines/clamav")
            eng = ClamscanBackend(str(bindir / f"clamscan{EXE}"), str(db))
            r = eng.scan_file(str(sample))
            report["checks"]["clamav_version"] = eng.info().version
            report["checks"]["clamav_eicar"] = r.verdict.value
            ok &= r.verdict.value == "infected"
        except Exception as e:
            report["checks"]["clamav_error"] = str(e)
            ok = False
        y = YaraEngine([app_dir() / "engines" / "yara-rules"])
        y.load()
        report["checks"]["yara_rules"] = y.rule_count
        report["checks"]["yara_eicar"] = y.scan_file(str(sample)).verdict.value
        ok &= y.rule_count > 0
        v = QuarantineVault(td / "vault")
        item = v.quarantine(str(sample), "Doubaj.SelfTest.EICAR", "ClamAV")
        moved = not sample.exists()
        v.restore(item.id, confirm=True)
        report["checks"]["quarantine_roundtrip"] = moved and sample.read_bytes() == eicar
        ok &= report["checks"]["quarantine_roundtrip"]
    report["success"] = bool(ok)
    Path(out_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if ok else 1


def main() -> int:
    if len(sys.argv) >= 3 and sys.argv[1] == "--selftest":
        return selftest(sys.argv[2])

    from PySide6.QtWidgets import QApplication

    from doubaj.core.config import AppPaths, default_data_dir
    from doubaj.core.services import AppService
    from doubaj.interface.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("DOUBAJ ANTIVIRUS")
    app.setQuitOnLastWindowClosed(True)
    svc = AppService(AppPaths(default_data_dir()))
    win = MainWindow(svc)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
