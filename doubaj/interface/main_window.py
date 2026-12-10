"""Main window: sidebar navigation + 9 pages, tray notifications, AR/FR switching."""
from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (QApplication, QHBoxLayout, QLabel, QListWidget, QListWidgetItem,
                               QMainWindow, QStackedWidget, QSystemTrayIcon, QVBoxLayout, QWidget)

from doubaj import APP_NAME
from doubaj.core.services import AppService
from doubaj.interface import i18n, pages, widgets
from doubaj.interface.i18n import tr
from doubaj.interface.theme import QSS

PAGE_KEYS = ["nav_home", "nav_scan", "nav_realtime", "nav_usb", "nav_quarantine", "nav_history",
             "nav_update", "nav_settings", "nav_about"]
PAGE_CLASSES = [pages.HomePage, pages.ScanPage, pages.RealtimePage, pages.UsbPage, pages.QuarantinePage,
                pages.HistoryPage, pages.UpdatePage, pages.SettingsPage, pages.AboutPage]


class MainWindow(QMainWindow):
    def __init__(self, svc: AppService, *, start_watchers: bool = True):
        super().__init__()
        self.svc = svc
        self.engine_status = None
        self.notifications: list[tuple[str, str]] = []
        self._status_thread = None
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(QIcon(widgets.logo_pixmap(256, text=False)))
        self.resize(1200, 780)
        self.setMinimumSize(900, 600)
        self.tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(self.windowIcon(), self)
            self.tray.setToolTip(APP_NAME)
            self.tray.activated.connect(lambda *_: (self.showNormal(), self.activateWindow()))
            self.tray.show()
        i18n.set_language(svc.settings.language)
        self.build()
        if start_watchers:
            usb_page = self.page(pages.UsbPage)
            try:
                svc.start_usb(on_inserted=usb_page.bridge.inserted.emit, on_removed=usb_page.bridge.removed.emit)
            except Exception as e:
                svc.db.log_error("usb", str(e))
            if svc.settings.realtime_enabled:
                rt = self.page(pages.RealtimePage)
                QTimer.singleShot(500, rt.toggle_rt)
            self.refresh_engine_status()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(2000)

    # ---------------------------------------------------------------- layout
    def build(self):
        QApplication.instance().setLayoutDirection(Qt.RightToLeft if i18n.is_rtl() else Qt.LeftToRight)
        self.setLayoutDirection(Qt.RightToLeft if i18n.is_rtl() else Qt.LeftToRight)
        self.setStyleSheet(QSS)
        root = QWidget()
        root.setObjectName("root")
        hl = QHBoxLayout(root)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.setSpacing(0)
        side = QWidget()
        side.setObjectName("sidebar")
        side.setFixedWidth(240)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 18, 0, 12)
        logo = QLabel()
        logo.setPixmap(widgets.logo_pixmap(84))
        logo.setAlignment(Qt.AlignCenter)
        name = QLabel("DOUBAJ ANTIVIRUS")
        name.setAlignment(Qt.AlignCenter)
        name.setStyleSheet("font-weight: 700; font-size: 12pt; letter-spacing: 1px;")
        sl.addWidget(logo)
        sl.addWidget(name)
        sl.addSpacing(12)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        for k in PAGE_KEYS:
            self.nav.addItem(QListWidgetItem(tr(k)))
        sl.addWidget(self.nav, 1)
        self.stack = QStackedWidget()
        self.pages = [cls(self.svc, self) for cls in PAGE_CLASSES]
        for p in self.pages:
            self.stack.addWidget(p)
        self.nav.currentRowChanged.connect(self._show)
        hl.addWidget(side)
        hl.addWidget(self.stack, 1)
        self.setCentralWidget(root)
        self.nav.setCurrentRow(0)
        self.refresh_all()

    def page(self, cls):
        return next(p for p in self.pages if isinstance(p, cls))

    def go(self, cls):
        self.nav.setCurrentRow(PAGE_CLASSES.index(cls))

    def _show(self, i: int):
        self.stack.setCurrentIndex(i)
        self.pages[i].refresh()

    def set_language(self, lang: str):
        if any(getattr(p, "running", lambda: False)() for p in self.pages):
            self.statusBar().showMessage("…", 2000)
            return
        i18n.set_language(lang)
        self.svc.settings.language = i18n.language()
        self.statusBar().clearMessage()
        idx = self.nav.currentRow()
        usb_running = self.svc.usb is not None
        self.build()
        if usb_running:
            up = self.page(pages.UsbPage)
            self.svc.usb.on_inserted, self.svc.usb.on_removed = up.bridge.inserted.emit, up.bridge.removed.emit
        self.nav.setCurrentRow(idx)

    # ---------------------------------------------------------------- state
    def refresh_engine_status(self, sync: bool = False):
        if sync:
            self._set_status(self.svc.engine_status())
            return
        if self._status_thread is not None and self._status_thread.isRunning():
            return
        self._status_thread = widgets.TaskThread(self.svc.engine_status)
        self._status_thread.done.connect(self._set_status)
        self._status_thread.start()

    def _set_status(self, st):
        self.engine_status = st
        self.refresh_all()

    def refresh_all(self):
        cur = self.stack.currentWidget()
        if cur is not None:
            cur.refresh()
        if self.tray:
            self.tray.setToolTip(f"{APP_NAME}")

    def _tick(self):
        cur = self.stack.currentWidget()
        if isinstance(cur, (pages.HomePage, pages.RealtimePage)):
            cur.refresh()

    def notify(self, title: str, message: str):
        self.notifications.append((title, message))
        if self.tray and self.tray.supportsMessages():
            self.tray.showMessage(title, message, QSystemTrayIcon.Warning, 10000)
        else:
            self.statusBar().showMessage(f"{title}: {message}", 10000)

    def start_scan_from_home(self, scan_type):
        self.go(pages.ScanPage)
        self.page(pages.ScanPage).start(scan_type)

    def closeEvent(self, e):
        for p in self.pages:
            job = getattr(p, "job", None)
            if job is not None and getattr(p, "running", lambda: False)():
                job.cancel()
                p.thread.wait(10000)
        self.svc.shutdown()
        if self.tray:
            self.tray.hide()
        super().closeEvent(e)
