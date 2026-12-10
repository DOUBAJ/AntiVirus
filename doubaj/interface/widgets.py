"""Reusable widgets: cards, status banner, real-data charts, helpers."""
from __future__ import annotations

from PySide6.QtCore import QByteArray, QRectF, Qt, QThread, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QMessageBox, QSizePolicy, QVBoxLayout,
                               QWidget)

from doubaj.interface import i18n
from doubaj.interface.theme import ACCENT, MUTED, PANEL2, TEXT, logo_svg


def svg_pixmap(svg: str, size: int) -> QPixmap:
    r = QSvgRenderer(QByteArray(svg.encode()))
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    r.render(p)
    p.end()
    return pm


def logo_pixmap(size: int, text: bool = True) -> QPixmap:
    return svg_pixmap(logo_svg(size, text), size)


def ask(parent, text: str) -> bool:
    """Confirmation dialog for every dangerous action (tests replace this function)."""
    box = QMessageBox(QMessageBox.Warning, i18n.tr("confirm_title"), text,
                      QMessageBox.Yes | QMessageBox.No, parent)
    box.setDefaultButton(QMessageBox.No)
    return box.exec() == QMessageBox.Yes


def info(parent, text: str) -> None:
    QMessageBox.information(parent, "DOUBAJ ANTIVIRUS", text)


def h(text: str, obj: str = "h2") -> QLabel:
    lab = QLabel(text)
    lab.setObjectName(obj)
    lab.setWordWrap(True)
    return lab


class Card(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(16, 14, 16, 14)


class StatCard(Card):
    def __init__(self, title: str, value: str = "—", color: str = ACCENT):
        super().__init__()
        self.title = QLabel(title)
        self.title.setObjectName("muted")
        self.title.setWordWrap(True)
        self.value = QLabel(value)
        self.value.setObjectName("big")
        self.value.setStyleSheet(f"color: {color};")
        self.lay.addWidget(self.title)
        self.lay.addWidget(self.value)
        self.setMinimumWidth(150)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)

    def set(self, value, color: str | None = None):
        self.value.setText(str(value))
        if color:
            self.value.setStyleSheet(f"color: {color};")


class StatusBanner(Card):
    def __init__(self):
        super().__init__()
        row = QHBoxLayout()
        self.icon = QLabel()
        self.icon.setPixmap(logo_pixmap(92))
        self.icon.setFixedSize(96, 96)
        col = QVBoxLayout()
        self.title = h("", "h1")
        self.sub = QLabel("")
        self.sub.setObjectName("muted")
        self.sub.setWordWrap(True)
        col.addWidget(self.title)
        col.addWidget(self.sub)
        col.addStretch()
        row.addWidget(self.icon)
        row.addSpacing(12)
        row.addLayout(col, 1)
        self.lay.addLayout(row)

    def set(self, title: str, sub: str, color: str):
        self.title.setText(title)
        self.title.setStyleSheet(f"color: {color};")
        self.sub.setText(sub)


class BarChart(QWidget):
    """Horizontal bar chart drawn with QPainter from real data (no sample values)."""

    def __init__(self, color: str = ACCENT):
        super().__init__()
        self.data: list[tuple[str, float]] = []
        self.color = QColor(color)
        self.setMinimumHeight(140)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

    def set_data(self, data: list[tuple[str, float]]):
        self.data = data
        self.setMinimumHeight(max(140, 30 * len(data) + 20))
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, hgt = self.width(), self.height()
        if not self.data:
            p.setPen(QColor(MUTED))
            p.drawText(self.rect(), Qt.AlignCenter, i18n.tr("no_data"))
            return
        rtl = self.layoutDirection() == Qt.RightToLeft
        label_w = min(170, int(w * 0.35))
        num_w = 60
        row_h = min(30, (hgt - 10) / len(self.data))
        vmax = max(v for _, v in self.data) or 1
        f = QFont(self.font())
        p.setFont(f)
        for i, (lab, v) in enumerate(self.data):
            y = 5 + i * row_h
            bar_len = (w - label_w - num_w - 20) * (v / vmax)
            if rtl:
                lab_rect = QRectF(w - label_w, y, label_w - 6, row_h)
                bar = QRectF(w - label_w - 10 - bar_len, y + row_h * 0.2, bar_len, row_h * 0.6)
                num_rect = QRectF(bar.left() - num_w - 6, y, num_w, row_h)
                lab_align, num_align = Qt.AlignRight | Qt.AlignVCenter, Qt.AlignRight | Qt.AlignVCenter
            else:
                lab_rect = QRectF(0, y, label_w - 6, row_h)
                bar = QRectF(label_w + 10, y + row_h * 0.2, bar_len, row_h * 0.6)
                num_rect = QRectF(bar.right() + 6, y, num_w, row_h)
                lab_align, num_align = Qt.AlignLeft | Qt.AlignVCenter, Qt.AlignLeft | Qt.AlignVCenter
            p.setPen(QColor(TEXT))
            p.drawText(lab_rect, lab_align, lab)
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(PANEL2))
            p.drawRoundedRect(QRectF(min(bar.left(), bar.right()), bar.top(), max(bar.width(), 2), bar.height()), 4, 4)
            p.setBrush(self.color)
            p.drawRoundedRect(bar, 4, 4)
            p.setPen(QColor(TEXT))
            p.drawText(num_rect, num_align, f"{int(v)}" if float(v).is_integer() else f"{v:.1f}")


class TaskThread(QThread):
    """Runs a blocking call (scan, update, export) outside the GUI thread."""
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, *args, **kw):
        super().__init__()
        self.fn, self.args, self.kw = fn, args, kw

    def run(self):
        try:
            self.done.emit(self.fn(*self.args, **self.kw))
        except Exception as e:   # shown to the user, never crashes the app
            self.failed.emit(f"{type(e).__name__}: {e}")
