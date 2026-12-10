# PyInstaller spec - DOUBAJ ANTIVIRUS (Windows, one-folder build).
# No UPX, no obfuscation, no single-file self-extraction: these trigger antivirus heuristics.
# Build:  pyinstaller --noconfirm installer/doubaj.spec
from pathlib import Path

ROOT = Path(SPECPATH).parent

a = Analysis(
    [str(ROOT / "doubaj" / "app.py")],
    pathex=[str(ROOT)],
    datas=[
        (str(ROOT / "assets"), "assets"),
        (str(ROOT / "engines" / "yara-rules"), "engines/yara-rules"),
        (str(ROOT / "engines" / "clamav"), "engines/clamav"),
        (str(ROOT / "documentation"), "documentation"),
        (str(ROOT / "LICENSE.txt"), "."),
    ],
    hiddenimports=["watchdog.observers.read_directory_changes", "PySide6.QtSvg"],
    excludes=["tkinter", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.Qt3DCore",
              "PySide6.QtMultimedia", "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtPdf"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="DOUBAJ_Antivirus",
    console=False,
    upx=False,
    icon=str(ROOT / "installer" / "doubaj.ico"),
    version=str(ROOT / "installer" / "version_info.txt"),
    uac_admin=False,          # runs as a normal user; admin only for installation
)
coll = COLLECT(exe, a.binaries, a.datas, upx=False, name="DOUBAJ Antivirus")
