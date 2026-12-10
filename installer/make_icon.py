"""Render assets/icon.svg to installer/doubaj.ico (multi-size) for the EXE and the setup."""
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PIL import Image  # noqa: E402
from PySide6.QtGui import QGuiApplication  # noqa: E402

from doubaj.interface.theme import logo_svg  # noqa: E402

app = QGuiApplication([])
from doubaj.interface.widgets import svg_pixmap  # noqa: E402

png = ROOT / "installer" / "icon_256.png"
svg_pixmap(logo_svg(256, text=False), 256).save(str(png))
Image.open(png).save(ROOT / "installer" / "doubaj.ico",
                     sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("icon ok")
