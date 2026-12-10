"""Dark cyber-security theme + shield logo (SVG, drawn by the program itself)."""
from __future__ import annotations

ACCENT = "#1FB6FF"
OK = "#2ECC71"
WARN = "#F5A623"
DANGER = "#E74C3C"
BG = "#0E1726"
PANEL = "#152238"
PANEL2 = "#1B2B45"
TEXT = "#E6EEF8"
MUTED = "#8FA3BF"

QSS = f"""
* {{ font-size: 10.5pt; color: {TEXT}; }}
QMainWindow, QWidget#root {{ background: {BG}; }}
QWidget#sidebar {{ background: #0A111E; }}
QListWidget#nav {{ background: transparent; border: none; outline: none; }}
QListWidget#nav::item {{ padding: 11px 14px; border-radius: 8px; margin: 2px 8px; color: {MUTED}; }}
QListWidget#nav::item:selected {{ background: {PANEL2}; color: {TEXT}; border-left: 3px solid {ACCENT}; }}
QListWidget#nav::item:hover {{ background: {PANEL}; }}
QFrame#card {{ background: {PANEL}; border-radius: 12px; border: 1px solid #22324F; }}
QLabel#h1 {{ font-size: 18pt; font-weight: 600; }}
QLabel#h2 {{ font-size: 13pt; font-weight: 600; }}
QLabel#muted {{ color: {MUTED}; }}
QLabel#big {{ font-size: 22pt; font-weight: 700; }}
QLabel#warnbox {{ background: #2A2414; border: 1px solid #5C4A1A; border-radius: 8px; padding: 8px; color: #F3D9A4; }}
QPushButton {{ background: {PANEL2}; border: 1px solid #2B3F63; border-radius: 8px; padding: 8px 16px; }}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:disabled {{ color: #5C6E88; border-color: #22324F; }}
QPushButton#primary {{ background: {ACCENT}; color: #04121F; border: none; font-weight: 600; }}
QPushButton#primary:disabled {{ background: #23506B; color: #8FA3BF; }}
QPushButton#danger {{ background: #5A1E1E; border-color: {DANGER}; }}
QProgressBar {{ background: {PANEL2}; border: none; border-radius: 6px; height: 14px; text-align: center; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 6px; }}
QTableWidget, QListWidget, QLineEdit, QSpinBox, QComboBox, QTextEdit, QPlainTextEdit {{
    background: {PANEL}; border: 1px solid #22324F; border-radius: 8px; gridline-color: #22324F;
    selection-background-color: #24476E; }}
QHeaderView::section {{ background: {PANEL2}; border: none; padding: 6px; color: {MUTED}; }}
QTabWidget::pane {{ border: 1px solid #22324F; border-radius: 8px; }}
QTabBar::tab {{ background: {PANEL}; padding: 7px 14px; margin: 1px; border-radius: 6px; }}
QTabBar::tab:selected {{ background: {PANEL2}; color: {ACCENT}; }}
QCheckBox::indicator {{ width: 16px; height: 16px; }}
QScrollArea {{ border: none; background: transparent; }}
QScrollBar:vertical {{ background: {BG}; width: 10px; margin: 0; }}
QScrollBar::handle:vertical {{ background: #2B3F63; border-radius: 5px; min-height: 30px; }}
QScrollBar:horizontal {{ background: {BG}; height: 10px; margin: 0; }}
QScrollBar::handle:horizontal {{ background: #2B3F63; border-radius: 5px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QStatusBar {{ background: #0A111E; color: {MUTED}; }}
"""


def logo_svg(size: int = 128, text: bool = True) -> str:
    """DOUBAJ shield: gradient shield, check mark (protection symbol) and the name."""
    name = ('<text x="64" y="104" text-anchor="middle" font-family="Segoe UI, DejaVu Sans, Arial" '
            'font-size="15" font-weight="700" fill="#FFFFFF" letter-spacing="1">DOUBAJ</text>') if text else ""
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#2FC4FF"/><stop offset="1" stop-color="#0B3D91"/>
    </linearGradient>
    <linearGradient id="r" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#7FE0FF"/><stop offset="1" stop-color="#1FB6FF"/>
    </linearGradient>
  </defs>
  <path d="M64 6 L112 22 V60 C112 92 90 112 64 122 C38 112 16 92 16 60 V22 Z" fill="url(#g)"
        stroke="url(#r)" stroke-width="4"/>
  <path d="M64 16 L102 29 V60 C102 85 85 101 64 110 C43 101 26 85 26 60 V29 Z" fill="none"
        stroke="#FFFFFF" stroke-opacity="0.25" stroke-width="2"/>
  <path d="M44 56 L58 70 L86 40" fill="none" stroke="#FFFFFF" stroke-width="9"
        stroke-linecap="round" stroke-linejoin="round"/>
  {name}
</svg>"""
