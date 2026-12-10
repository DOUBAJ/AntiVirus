"""The nine pages of DOUBAJ ANTIVIRUS. Every number shown comes from the services layer."""
from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QFileDialog, QGridLayout,
                               QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget,
                               QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSpinBox,
                               QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget)

from doubaj import APP_NAME, APP_VERSION, DESCRIPTION, DEVELOPER
from doubaj.core.models import ScanProgress, ScanType
from doubaj.core.services import AppService
from doubaj.interface import i18n, widgets
from doubaj.interface.i18n import CATEGORY, SCAN_TYPE, SEVERITY, STATUS, VERDICT, label, tr
from doubaj.interface.theme import ACCENT, DANGER, OK, WARN
from doubaj.interface.widgets import BarChart, Card, StatCard, StatusBanner, TaskThread, h
from doubaj.usb.drives import DriveInfo


def _fmt_dt(iso: str | None) -> str:
    if not iso:
        return tr("never")
    return iso.replace("T", " ")[:16]


def _fmt_secs(s: float) -> str:
    s = int(s)
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def _table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setWordWrap(False)
    hh = t.horizontalHeader()
    hh.setSectionResizeMode(QHeaderView.Interactive)
    hh.setStretchLastSection(True)
    return t


def _fill(t: QTableWidget, rows: list[list], keys: list | None = None):
    t.setRowCount(0)
    for i, row in enumerate(rows):
        t.insertRow(i)
        for j, v in enumerate(row):
            it = QTableWidgetItem("" if v is None else str(v))
            it.setToolTip("" if v is None else str(v))
            if keys is not None and j == 0:
                it.setData(Qt.UserRole, keys[i])
            t.setItem(i, j, it)
    t.resizeColumnsToContents()


class Page(QWidget):
    def __init__(self, svc: AppService, win):
        super().__init__()
        self.svc, self.win = svc, win
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        inner.setObjectName("root")
        self.lay = QVBoxLayout(inner)
        self.lay.setContentsMargins(24, 20, 24, 20)
        self.lay.setSpacing(14)
        scroll.setWidget(inner)
        outer.addWidget(scroll)

    def refresh(self):
        pass


# ============================================================================ 1. Accueil
class HomePage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        self.banner = StatusBanner()
        self.lay.addWidget(self.banner)
        grid = QGridLayout()
        self.c_update = StatCard(tr("last_update"))
        self.c_files = StatCard(tr("files_scanned"))
        self.c_threats = StatCard(tr("threats_found"), color=DANGER)
        self.c_quar = StatCard(tr("quarantined"), color=WARN)
        self.c_rt = StatCard(tr("realtime"))
        for i, c in enumerate([self.c_update, self.c_files, self.c_threats, self.c_quar, self.c_rt]):
            grid.addWidget(c, i // 3, i % 3)
        self.lay.addLayout(grid)
        self.engine_lbl = QLabel()
        self.engine_lbl.setObjectName("muted")
        self.engine_lbl.setWordWrap(True)
        self.lay.addWidget(self.engine_lbl)
        charts = QHBoxLayout()
        c1, c2 = Card(), Card()
        c1.lay.addWidget(h(tr("by_category")))
        self.cat_chart = BarChart(DANGER)
        c1.lay.addWidget(self.cat_chart)
        c2.lay.addWidget(h(tr("recent_scans")))
        self.scan_chart = BarChart(ACCENT)
        c2.lay.addWidget(self.scan_chart)
        charts.addWidget(c1, 1)
        charts.addWidget(c2, 1)
        self.lay.addLayout(charts)
        quick = QHBoxLayout()
        b = QPushButton(tr("quick_scan"))
        b.setObjectName("primary")
        b.clicked.connect(lambda: self.win.start_scan_from_home(ScanType.QUICK))
        quick.addWidget(b)
        quick.addStretch()
        self.lay.addLayout(quick)
        self.lay.addStretch()

    def refresh(self):
        st = self.svc.stats()
        es = self.win.engine_status
        open_threats = len(self.svc.open_threats())
        if es is not None and not es.available:
            self.banner.set(tr("status_bad"), es.error, DANGER)
        elif open_threats:
            self.banner.set(tr("status_warn"), f"{open_threats} {tr('threats_open')}", WARN)
        elif not st["realtime"]:
            self.banner.set(tr("status_ok"), tr("rt_off_hint"), OK)
        else:
            self.banner.set(tr("status_ok"), tr("app_desc"), OK)
        self.c_update.set(_fmt_dt(st["last_clamav_update"]))
        self.c_update.value.setStyleSheet("font-size: 13pt; font-weight: 600;")
        self.c_files.set(f"{st['files_scanned']:,}".replace(",", " "))
        self.c_threats.set(st["threats"])
        self.c_quar.set(st["quarantine_items"])
        self.c_rt.set(tr("on") if st["realtime"] else tr("off"), OK if st["realtime"] else WARN)
        if es is not None and es.available:
            self.engine_lbl.setText(f"{tr('engine')}: {es.version} — {tr('yara_rules')}: {es.yara_rules}")
        cats = self.svc.db.threat_counts_by_category()
        self.cat_chart.set_data([(label(CATEGORY, k), v) for k, v in cats.items()])
        scans = list(reversed(self.svc.db.scans(8)))
        self.scan_chart.set_data([(f"#{s['id']} {label(SCAN_TYPE, s['scan_type'])}", s["files_scanned"]) for s in scans])


# ============================================================================ 2. Analyse
class ScanBridge(QObject):
    progress = Signal(object)
    result = Signal(object)
    finished = Signal(object)


class ScanPage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        self.job = None
        self.scan_id = None
        self.thread = None
        self.custom_targets: list[str] = []
        self.bridge = ScanBridge()
        self.bridge.progress.connect(self._on_progress)
        self.bridge.result.connect(self._on_result)
        self.lay.addWidget(h(tr("nav_scan"), "h1"))
        modes = QHBoxLayout()
        self.mode_buttons = {}
        for st, key, desc in [(ScanType.QUICK, "quick_scan", "quick_desc"),
                              (ScanType.FULL, "full_scan", "full_desc"),
                              (ScanType.CUSTOM, "custom_scan", "custom_desc")]:
            c = Card()
            c.lay.addWidget(h(tr(key)))
            d = QLabel(tr(desc))
            d.setObjectName("muted")
            d.setWordWrap(True)
            c.lay.addWidget(d)
            if st == ScanType.CUSTOM:
                row = QHBoxLayout()
                bf = QPushButton(tr("choose_folder"))
                bf.clicked.connect(self._pick_folder)
                bfi = QPushButton(tr("choose_file"))
                bfi.clicked.connect(self._pick_file)
                row.addWidget(bf)
                row.addWidget(bfi)
                c.lay.addLayout(row)
                self.custom_lbl = QLabel("")
                self.custom_lbl.setObjectName("muted")
                self.custom_lbl.setWordWrap(True)
                c.lay.addWidget(self.custom_lbl)
            b = QPushButton(tr("start"))
            b.setObjectName("primary")
            b.clicked.connect(lambda _=False, s=st: self.start(s))
            c.lay.addWidget(b)
            self.mode_buttons[st] = b
            modes.addWidget(c, 1)
        self.lay.addLayout(modes)

        prog = Card()
        self.state_lbl = h("", "h2")
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.cur_lbl = QLabel("")
        self.cur_lbl.setObjectName("muted")
        self.cur_lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.cur_lbl.setMinimumWidth(100)
        stats = QHBoxLayout()
        self.s_files = StatCard(tr("files_scanned"), "0")
        self.s_threats = StatCard(tr("threats_found"), "0", DANGER)
        self.s_err = StatCard(tr("errors"), "0", WARN)
        self.s_time = StatCard(tr("elapsed"), "00:00:00")
        for c in (self.s_files, self.s_threats, self.s_err, self.s_time):
            stats.addWidget(c)
        ctl = QHBoxLayout()
        self.b_pause = QPushButton(tr("pause"))
        self.b_pause.clicked.connect(self.toggle_pause)
        self.b_cancel = QPushButton(tr("cancel"))
        self.b_cancel.setObjectName("danger")
        self.b_cancel.clicked.connect(self.cancel)
        ctl.addStretch()
        ctl.addWidget(self.b_pause)
        ctl.addWidget(self.b_cancel)
        for wdg in (self.state_lbl, self.bar, self.cur_lbl):
            prog.lay.addWidget(wdg)
        prog.lay.addLayout(stats)
        prog.lay.addLayout(ctl)
        self.lay.addWidget(prog)

        res = Card()
        res.lay.addWidget(h(tr("results")))
        self.table = _table([tr("col_name"), tr("col_path"), tr("col_type"), tr("col_engine"),
                             tr("col_severity"), tr("col_result")])
        self.table.setMinimumHeight(180)
        res.lay.addWidget(self.table)
        act = QHBoxLayout()
        self.b_quar = QPushButton(tr("quarantine_sel"))
        self.b_quar.setObjectName("primary")
        self.b_quar.clicked.connect(self.quarantine_selected)
        self.b_fp = QPushButton(tr("false_positive"))
        self.b_fp.clicked.connect(lambda: self._mark("fp"))
        self.b_ign = QPushButton(tr("ignore"))
        self.b_ign.clicked.connect(lambda: self._mark("ignore"))
        act.addWidget(self.b_quar)
        act.addWidget(self.b_fp)
        act.addWidget(self.b_ign)
        act.addStretch()
        res.lay.addLayout(act)
        self.lay.addWidget(res)
        self._set_running(False)

    # ---------------------------------------------------------------- actions
    def _pick_folder(self):
        d = QFileDialog.getExistingDirectory(self, tr("choose_folder"))
        if d:
            self.set_custom([d])

    def _pick_file(self):
        f, _ = QFileDialog.getOpenFileName(self, tr("choose_file"))
        if f:
            self.set_custom([f])

    def set_custom(self, targets: list[str]):
        self.custom_targets = targets
        self.custom_lbl.setText("\n".join(targets))

    def _set_running(self, running: bool):
        for b in self.mode_buttons.values():
            b.setEnabled(not running)
        self.b_pause.setEnabled(running)
        self.b_cancel.setEnabled(running)

    def running(self) -> bool:
        return self.thread is not None and self.thread.isRunning()

    def start(self, scan_type: ScanType):
        if self.running():
            return
        if scan_type == ScanType.CUSTOM and not self.custom_targets:
            self._pick_folder()
            if not self.custom_targets:
                return
        try:
            self.job, self.scan_id = self.svc.create_scan(
                scan_type, self.custom_targets if scan_type == ScanType.CUSTOM else None,
                on_progress=self.bridge.progress.emit, on_result=self.bridge.result.emit)
        except Exception as e:
            self.state_lbl.setText(f"{tr('state_failed')}: {e}")
            self.state_lbl.setStyleSheet(f"color: {DANGER};")
            return
        self.job.progress_interval = 0.1
        self.table.setRowCount(0)
        self._rows: list[dict] = []
        self.state_lbl.setText(tr("counting"))
        self.state_lbl.setStyleSheet("")
        self.bar.setRange(0, 0)
        self.b_pause.setText(tr("pause"))
        self._set_running(True)
        self.thread = TaskThread(self.job.run)
        self.thread.done.connect(self._on_finished)
        self.thread.failed.connect(lambda m: self._on_finished(None, m))
        self.thread.start()

    def toggle_pause(self):
        if not self.job:
            return
        if self.job.state == "paused":
            self.job.resume()
            self.b_pause.setText(tr("pause"))
        else:
            self.job.pause()
            self.b_pause.setText(tr("resume"))
            self.state_lbl.setText(tr("state_paused"))

    def cancel(self):
        if self.job:
            self.job.cancel()

    def _on_progress(self, p: ScanProgress):
        if p.total_files is not None:
            self.bar.setRange(0, 100)
            self.bar.setValue(int(p.percent or 0))
        if p.state == "running":
            self.state_lbl.setText(tr("state_running"))
        self.cur_lbl.setText(f"{tr('current_file')}: {p.current_file or ''}")
        self.s_files.set(p.files_done)
        self.s_threats.set(p.threats_found)
        self.s_err.set(p.errors)
        self.s_time.set(_fmt_secs(p.elapsed_seconds))

    def _on_result(self, r):
        if not r.is_threat:
            return
        d = r.detections[0]
        row = self.table.rowCount()
        self.table.insertRow(row)
        vals = [d.name, r.path, label(CATEGORY, d.category.value), d.engine,
                label(SEVERITY, d.severity.value), tr("confirmed") if d.confirmed else tr("suspicious")]
        for j, v in enumerate(vals):
            it = QTableWidgetItem(v)
            it.setToolTip(v)
            self.table.setItem(row, j, it)

    def _on_finished(self, summary, error: str | None = None):
        s = self.job.summary
        self.svc.finish_scan(self.scan_id, self.job)
        key = {"finished": "state_finished", "cancelled": "state_cancelled"}.get(s.state, "state_failed")
        self.state_lbl.setText(tr(key) + (f": {error}" if error else ""))
        self.state_lbl.setStyleSheet(f"color: {DANGER if s.threats else OK};")
        self.bar.setRange(0, 100)
        if s.state == "finished":
            self.bar.setValue(100)
        self.s_files.set(s.files_scanned)
        self.s_threats.set(len(s.threats))
        self.s_err.set(len(s.errors))
        self.s_time.set(_fmt_secs(s.duration))
        self.cur_lbl.setText("")
        self._set_running(False)
        self._threat_ids = {t["path"]: t["id"] for t in self.svc.db.threats() if t["scan_id"] == self.scan_id}
        self.thread = None
        if s.threats:
            self.win.notify(tr("alert_title"), f"{len(s.threats)} — {tr('alert_review')}")
        self.win.refresh_all()

    def _selected_paths(self) -> list[str]:
        rows = sorted({i.row() for i in self.table.selectedIndexes()})
        return [self.table.item(r, 1).text() for r in rows]

    def quarantine_selected(self):
        paths = self._selected_paths()
        if not paths or not widgets.ask(self, tr("confirm_quarantine", n=len(paths))):
            return
        errors = []
        for p in paths:
            tid = getattr(self, "_threat_ids", {}).get(p)
            if tid is None:
                continue
            try:
                self.svc.quarantine_threat(tid, confirmed=True)
                for r in range(self.table.rowCount()):
                    if self.table.item(r, 1).text() == p:
                        self.table.item(r, 5).setText(label(STATUS, "quarantined"))
            except Exception as e:
                errors.append(f"{p}: {e}")
                self.svc.db.log_error("quarantine", f"{p}: {e}")
        if errors:
            widgets.info(self, "\n".join(errors))
        self.win.refresh_all()

    def _mark(self, what: str):
        for p in self._selected_paths():
            tid = getattr(self, "_threat_ids", {}).get(p)
            if tid is None:
                continue
            (self.svc.mark_false_positive if what == "fp" else self.svc.ignore_threat)(tid)
            for r in range(self.table.rowCount()):
                if self.table.item(r, 1).text() == p:
                    self.table.item(r, 5).setText(label(STATUS, "false_positive" if what == "fp" else "ignored"))
        self.win.refresh_all()


# ============================================================================ 3. Temps réel
class RealtimeBridge(QObject):
    alert = Signal(object)


class RealtimePage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        self.bridge = RealtimeBridge()
        self.bridge.alert.connect(self._on_alert)
        self.lay.addWidget(h(tr("rt_title"), "h1"))
        d = QLabel(tr("rt_desc"))
        d.setWordWrap(True)
        self.lay.addWidget(d)
        warn = QLabel(tr("rt_limit"))
        warn.setObjectName("warnbox")
        warn.setWordWrap(True)
        self.lay.addWidget(warn)
        c = Card()
        row = QHBoxLayout()
        self.state = StatCard(tr("realtime"))
        self.scanned = StatCard(tr("files_scanned"), "0")
        self.threats = StatCard(tr("threats_found"), "0", DANGER)
        for x in (self.state, self.scanned, self.threats):
            row.addWidget(x)
        c.lay.addLayout(row)
        self.toggle = QPushButton()
        self.toggle.setObjectName("primary")
        self.toggle.clicked.connect(self.toggle_rt)
        c.lay.addWidget(self.toggle)
        self.auto = QCheckBox(tr("auto_quarantine"))
        self.auto.setChecked(svc.settings.realtime_auto_quarantine)
        self.auto.toggled.connect(self._auto_changed)
        c.lay.addWidget(self.auto)
        self.lay.addWidget(c)
        fc = Card()
        fc.lay.addWidget(h(tr("rt_folders")))
        self.folders = QListWidget()
        self.folders.setMaximumHeight(120)
        saved = svc.db.get_setting("realtime_folders") or svc.default_realtime_folders()
        self.folders.addItems(saved)
        fc.lay.addWidget(self.folders)
        r2 = QHBoxLayout()
        ba = QPushButton(tr("add_folder"))
        ba.clicked.connect(self._add)
        br = QPushButton(tr("remove"))
        br.clicked.connect(lambda: [self.folders.takeItem(self.folders.row(i))
                                    for i in self.folders.selectedItems()])
        r2.addWidget(ba)
        r2.addWidget(br)
        r2.addStretch()
        fc.lay.addLayout(r2)
        self.lay.addWidget(fc)
        ec = Card()
        ec.lay.addWidget(h(tr("rt_events")))
        self.events = _table([tr("col_date"), tr("col_name"), tr("col_path"), tr("col_result")])
        self.events.setMinimumHeight(150)
        ec.lay.addWidget(self.events)
        self.lay.addWidget(ec)

    def folder_list(self) -> list[str]:
        return [self.folders.item(i).text() for i in range(self.folders.count())]

    def add_folder(self, path: str):
        if path not in self.folder_list():
            self.folders.addItem(path)

    def _add(self):
        d = QFileDialog.getExistingDirectory(self, tr("add_folder"))
        if d:
            self.add_folder(d)

    def _auto_changed(self, v: bool):
        self.svc.settings.realtime_auto_quarantine = v
        self.svc.save_settings()

    def toggle_rt(self):
        if self.svc.realtime is not None:
            self.svc.stop_realtime()
        else:
            folders = self.folder_list()
            self.svc.db.set_setting("realtime_folders", folders)
            try:
                self.svc.start_realtime(folders, on_alert=self.bridge.alert.emit)
            except Exception as e:
                widgets.info(self, f"{tr('failed')}: {e}")
        self.svc.save_settings()
        self.win.refresh_all()

    def _on_alert(self, ev):
        r = ev.result
        row = 0
        self.events.insertRow(row)
        action = label(STATUS, "quarantined") if ev.action == "quarantined" else \
            (label(VERDICT, r.verdict.value) + (f" ({ev.detail})" if ev.detail else ""))
        for j, v in enumerate([time.strftime("%H:%M:%S"), r.detections[0].name, r.path, action]):
            self.events.setItem(row, j, QTableWidgetItem(v))
        msg = r.path + "\n" + (tr("alert_quarantined") if ev.action == "quarantined" else tr("alert_review"))
        self.win.notify(tr("alert_title"), msg)
        self.win.refresh_all()

    def refresh(self):
        rt = self.svc.realtime
        on = rt is not None and rt.running
        self.state.set(tr("on") if on else tr("off"), OK if on else WARN)
        self.toggle.setText(tr("rt_disable") if on else tr("rt_enable"))
        if rt:
            self.scanned.set(rt.stats.scanned)
            self.threats.set(rt.stats.threats)


# ============================================================================ 4. USB
class UsbBridge(QObject):
    inserted = Signal(object)
    removed = Signal(object)


class UsbPage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        self.bridge = UsbBridge()
        self.bridge.inserted.connect(self._on_inserted)
        self.bridge.removed.connect(lambda _: self.refresh())
        self.lay.addWidget(h(tr("usb_title"), "h1"))
        d = QLabel(tr("usb_desc"))
        d.setWordWrap(True)
        self.lay.addWidget(d)
        warn = QLabel(tr("usb_limit"))
        warn.setObjectName("warnbox")
        warn.setWordWrap(True)
        self.lay.addWidget(warn)
        self.list_card = Card()
        self.lay.addWidget(self.list_card)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.lay.addWidget(self.status)
        self.table = _table([tr("col_name"), tr("col_path"), tr("col_engine"), tr("col_result")])
        self.table.setMinimumHeight(150)
        self.lay.addWidget(self.table)
        self.lay.addStretch()
        self.thread = None
        self.last_summary = None

    def _on_inserted(self, drive: DriveInfo):
        self.refresh()
        if self.svc.settings.usb_prompt_on_insert:
            self.win.notify(tr("usb_inserted"), f"{drive.display_name} — {drive.size_text}")

    def refresh(self):
        while self.list_card.lay.count():
            it = self.list_card.lay.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        drives = self.svc.usb.drives if self.svc.usb else []
        if not drives:
            lab = QLabel(tr("usb_none"))
            lab.setObjectName("muted")
            self.list_card.lay.addWidget(lab)
        for dr in drives:
            row = QWidget()
            hl = QHBoxLayout(row)
            hl.addWidget(QLabel(f"<b>{dr.display_name}</b>  —  {dr.size_text}  ({dr.filesystem})"))
            hl.addStretch()
            b = QPushButton(tr("usb_scan"))
            b.setObjectName("primary")
            b.clicked.connect(lambda _=False, x=dr: self.scan(x))
            hl.addWidget(b)
            self.list_card.lay.addWidget(row)

    def scan(self, drive: DriveInfo):
        if self.thread is not None and self.thread.isRunning():
            return
        self.status.setText(f"{tr('state_running')} {drive.display_name}")
        self.thread = TaskThread(self.svc.scan_usb, drive)
        self.thread.done.connect(self._done)
        self.thread.failed.connect(lambda m: self.status.setText(f"{tr('state_failed')}: {m}"))
        self.thread.start()

    def _done(self, summary):
        self.last_summary = summary
        self.status.setText(f"{tr('state_finished')}: {summary.files_scanned} — "
                            f"{tr('threats_found')}: {len(summary.threats)}")
        _fill(self.table, [[t.detections[0].name, t.path, t.detections[0].engine,
                            label(VERDICT, t.verdict.value)] for t in summary.threats])
        if summary.threats:
            self.win.notify(tr("alert_title"), tr("alert_review"))
        self.win.refresh_all()


# ============================================================================ 5. Quarantaine
class QuarantinePage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        self.lay.addWidget(h(tr("q_title"), "h1"))
        d = QLabel(tr("q_desc"))
        d.setObjectName("muted")
        self.lay.addWidget(d)
        self.table = _table([tr("col_name"), tr("col_origin"), tr("col_date"), tr("col_engine"), tr("col_sha")])
        self.table.setMinimumHeight(300)
        self.lay.addWidget(self.table, 1)
        row = QHBoxLayout()
        self.b_restore = QPushButton(tr("restore"))
        self.b_restore.clicked.connect(self.restore)
        self.b_delete = QPushButton(tr("delete"))
        self.b_delete.setObjectName("danger")
        self.b_delete.clicked.connect(self.delete)
        b_ref = QPushButton(tr("refresh"))
        b_ref.clicked.connect(self.refresh)
        for b in (self.b_restore, self.b_delete):
            row.addWidget(b)
        row.addStretch()
        row.addWidget(b_ref)
        self.lay.addLayout(row)

    def refresh(self):
        items = self.svc.vault.items()
        _fill(self.table, [[i.threat_name, i.original_path, _fmt_dt(i.quarantined_at), i.engine, i.sha256]
                           for i in items], keys=[i.id for i in items])

    def _selected_id(self) -> str | None:
        rows = {i.row() for i in self.table.selectedIndexes()}
        if len(rows) != 1:
            return None
        return self.table.item(rows.pop(), 0).data(Qt.UserRole)

    def restore(self):
        qid = self._selected_id()
        if qid and widgets.ask(self, tr("confirm_restore")):
            try:
                self.svc.restore(qid, confirmed=True)
            except Exception as e:
                widgets.info(self, f"{tr('failed')}: {e}")
            self.win.refresh_all()

    def delete(self):
        qid = self._selected_id()
        if qid and widgets.ask(self, tr("confirm_delete")):
            self.svc.delete_quarantined(qid, confirmed=True)
            self.win.refresh_all()


# ============================================================================ 6. Historique
class HistoryPage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        top = QHBoxLayout()
        top.addWidget(h(tr("hist_title"), "h1"), 1)
        self.b_csv = QPushButton(tr("export_csv"))
        self.b_csv.clicked.connect(self._csv)
        self.b_pdf = QPushButton(tr("export_pdf"))
        self.b_pdf.setObjectName("primary")
        self.b_pdf.clicked.connect(self._pdf)
        top.addWidget(self.b_csv)
        top.addWidget(self.b_pdf)
        self.lay.addLayout(top)
        self.tabs = QTabWidget()
        self.t_scans = _table(["#", tr("col_type"), tr("col_date"), tr("col_status"), tr("files_scanned"),
                               tr("threats_found"), tr("errors"), tr("skipped"), tr("elapsed")])
        self.t_threats = _table([tr("col_date"), tr("col_name"), tr("col_path"), tr("col_type"),
                                 tr("col_engine"), tr("col_severity"), tr("col_result"), tr("col_status")])
        self.t_actions = _table([tr("col_date"), "Action", tr("col_path"), "Détail", tr("confirm_title")])
        self.t_updates = _table([tr("col_date"), "Composant", tr("col_result"), tr("version"), "Message"])
        self.t_errors = _table([tr("col_date"), "Source", "Message"])
        for t, k in [(self.t_scans, "tab_scans"), (self.t_threats, "tab_threats"), (self.t_actions, "tab_actions"),
                     (self.t_updates, "tab_updates"), (self.t_errors, "tab_errors")]:
            self.tabs.addTab(t, tr(k))
        self.tabs.setMinimumHeight(380)
        self.lay.addWidget(self.tabs, 1)
        self.msg = QLabel("")
        self.msg.setObjectName("muted")
        self.lay.addWidget(self.msg)

    def refresh(self):
        db = self.svc.db
        _fill(self.t_scans, [[s["id"], label(SCAN_TYPE, s["scan_type"]), _fmt_dt(s["started_at"]), s["state"], s["files_scanned"],
                              s["threats"], s["errors"], s["skipped"], _fmt_secs(s["duration"] or 0)]
                             for s in db.scans()])
        _fill(self.t_threats, [[_fmt_dt(t["detected_at"]), t["name"], t["path"], label(CATEGORY, t["category"]),
                                t["engine"], label(SEVERITY, t["severity"]), label(VERDICT, t["verdict"]),
                                label(STATUS, t["status"])] for t in db.threats()])
        _fill(self.t_actions, [[_fmt_dt(a["at"]), a["action"], a["target"], a["detail"],
                                "✔" if a["user_confirmed"] else ""] for a in db.actions()])
        _fill(self.t_updates, [[_fmt_dt(u["at"]), u["component"], "✔" if u["success"] else "✘", u["version"],
                                u["message"]] for u in db.updates()])
        _fill(self.t_errors, [[_fmt_dt(e["at"]), e["source"], e["message"]] for e in db.errors()])

    def export_csv_to(self, folder: Path) -> list[Path]:
        files = self.svc.export_csv(folder)
        self.msg.setText(f"{tr('done')}: {folder}")
        return files

    def export_pdf_to(self, path: Path) -> Path:
        p = self.svc.export_pdf(path)
        self.msg.setText(f"{tr('done')}: {p}")
        return p

    def _csv(self):
        d = QFileDialog.getExistingDirectory(self, tr("export_csv"))
        if d:
            self.export_csv_to(Path(d))

    def _pdf(self):
        f, _ = QFileDialog.getSaveFileName(self, tr("export_pdf"), "rapport_doubaj.pdf", "PDF (*.pdf)")
        if f:
            self.export_pdf_to(Path(f))


# ============================================================================ 7. Mise à jour
class UpdatePage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        self.lay.addWidget(h(tr("upd_title"), "h1"))
        d = QLabel(tr("upd_desc"))
        d.setWordWrap(True)
        d.setObjectName("muted")
        self.lay.addWidget(d)
        c = Card()
        row = QHBoxLayout()
        self.c_clam = StatCard(f"ClamAV — {tr('last_update')}")
        self.c_sig = StatCard(tr("signatures"))
        self.c_yara = StatCard(tr("yara_rules"))
        for x in (self.c_clam, self.c_sig, self.c_yara):
            row.addWidget(x)
        c.lay.addLayout(row)
        b = QHBoxLayout()
        self.b_clam = QPushButton(tr("upd_clamav"))
        self.b_clam.setObjectName("primary")
        self.b_clam.clicked.connect(self.update_clamav)
        self.b_yara = QPushButton(tr("upd_yara"))
        self.b_yara.clicked.connect(self.update_yara)
        b.addWidget(self.b_clam)
        b.addWidget(self.b_yara)
        b.addStretch()
        c.lay.addLayout(b)
        c.lay.addWidget(QLabel(tr("upd_url")))
        self.url = QLineEdit(svc.db.get_setting("yara_update_url", ""))
        self.url.setPlaceholderText("https://…/doubaj-rules")
        c.lay.addWidget(self.url)
        self.lay.addWidget(c)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(160)
        self.lay.addWidget(self.log)
        self.thread = None

    def refresh(self):
        last = self.svc.db.last_successful_update("clamav")
        self.c_clam.set(_fmt_dt(last["at"]) if last else tr("never"))
        self.c_clam.value.setStyleSheet("font-size: 13pt; font-weight: 600;")
        es = self.win.engine_status
        self.c_sig.set(f"daily {es.db_version}" if es and es.db_version else "—")
        self.c_sig.value.setStyleSheet("font-size: 13pt; font-weight: 600;")
        self.c_yara.set(self.svc.yara.rule_count)

    def _run(self, fn, *args):
        if self.thread is not None and self.thread.isRunning():
            return
        self.b_clam.setEnabled(False)
        self.b_yara.setEnabled(False)
        self.log.appendPlainText(tr("upd_running"))
        self.thread = TaskThread(fn, *args)
        self.thread.done.connect(self._done)
        self.thread.failed.connect(lambda m: self._done(None, m))
        self.thread.start()

    def _done(self, result, err: str | None = None):
        self.b_clam.setEnabled(True)
        self.b_yara.setEnabled(True)
        msg = err or getattr(result, "message", str(result))
        ok = result is not None and getattr(result, "success", False)
        self.log.appendPlainText(("✔ " if ok else "✘ ") + msg)
        self.win.refresh_engine_status()
        self.win.refresh_all()

    def update_clamav(self):
        self._run(self.svc.update_clamav)

    def update_yara(self):
        self.svc.db.set_setting("yara_update_url", self.url.text().strip())
        self._run(self.svc.update_yara, self.url.text().strip())


# ============================================================================ 8. Paramètres
class SettingsPage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        s = svc.settings
        self.lay.addWidget(h(tr("nav_settings"), "h1"))
        c = Card()
        g = QGridLayout()
        g.addWidget(QLabel(tr("set_language")), 0, 0)
        self.lang = QComboBox()
        self.lang.addItem("Français", "fr")
        self.lang.addItem("العربية", "ar")
        self.lang.setCurrentIndex(1 if s.language == "ar" else 0)
        g.addWidget(self.lang, 0, 1)
        g.addWidget(QLabel(tr("set_max_size")), 1, 0)
        self.max_size = QSpinBox()
        self.max_size.setRange(1, 4096)
        self.max_size.setValue(s.max_file_size_mb)
        g.addWidget(self.max_size, 1, 1)
        c.lay.addLayout(g)
        self.archives = QCheckBox(tr("set_archives"))
        self.archives.setChecked(s.scan_archives)
        self.usb_prompt = QCheckBox(tr("set_usb_prompt"))
        self.usb_prompt.setChecked(s.usb_prompt_on_insert)
        c.lay.addWidget(self.archives)
        c.lay.addWidget(self.usb_prompt)
        c.lay.addWidget(h(tr("set_exclusions")))
        self.excl = QPlainTextEdit("\n".join(s.exclusions))
        self.excl.setMaximumHeight(120)
        c.lay.addWidget(self.excl)
        self.b_save = QPushButton(tr("save"))
        self.b_save.setObjectName("primary")
        self.b_save.clicked.connect(self.save)
        c.lay.addWidget(self.b_save)
        self.lay.addWidget(c)
        self.lay.addStretch()

    def save(self):
        s = self.svc.settings
        new_lang = self.lang.currentData()
        s.max_file_size_mb = self.max_size.value()
        s.scan_archives = self.archives.isChecked()
        s.usb_prompt_on_insert = self.usb_prompt.isChecked()
        s.exclusions = [x.strip() for x in self.excl.toPlainText().splitlines() if x.strip()]
        changed = new_lang != s.language
        s.language = new_lang
        self.svc.save_settings()
        self.svc.db.log_action("settings", "settings.json", "", user_confirmed=True)
        if changed:
            self.win.set_language(new_lang)
        else:
            self.win.statusBar().showMessage(tr("saved"), 4000)


# ============================================================================ 9. À propos
COMPONENTS = [
    ("ClamAV", "GPL-2.0", "Cisco Talos — moteur de signatures (exécutable séparé)"),
    ("YARA / yara-python", "BSD-3-Clause / Apache-2.0", "VirusTotal — analyse de motifs"),
    ("Qt 6 / PySide6", "LGPL-3.0", "The Qt Company — interface graphique"),
    ("Python", "PSF License", "Python Software Foundation"),
    ("SQLite", "Domaine public", "Base de données locale"),
    ("watchdog", "Apache-2.0", "Surveillance des fichiers (ReadDirectoryChangesW)"),
    ("pywin32", "PSF", "API Windows"),
    ("cryptography", "Apache-2.0 / BSD", "Vérification Ed25519 des mises à jour"),
    ("reportlab", "BSD", "Rapports PDF"),
    ("arabic-reshaper / python-bidi", "MIT / LGPL-3.0", "Texte arabe dans les PDF"),
    ("DejaVu Sans", "Bitstream Vera / DejaVu", "Police des rapports"),
    ("Signatures ClamAV", "Cisco Talos", "Téléchargées depuis database.clamav.net"),
]


class AboutPage(Page):
    def __init__(self, svc, win):
        super().__init__(svc, win)
        top = QHBoxLayout()
        lg = QLabel()
        lg.setPixmap(widgets.logo_pixmap(120))
        top.addWidget(lg)
        col = QVBoxLayout()
        col.addWidget(h(APP_NAME, "h1"))
        col.addWidget(QLabel(f"{tr('version')} {APP_VERSION}"))
        col.addWidget(QLabel(f"{tr('developer')}: {DEVELOPER}"))
        dl = QLabel(DESCRIPTION if i18n.language() == "fr" else tr("app_desc"))
        dl.setObjectName("muted")
        col.addWidget(dl)
        top.addLayout(col, 1)
        self.lay.addLayout(top)
        self.lay.addWidget(h(tr("about_components")))
        t = _table(["Composant", "Licence", "Rôle"])
        _fill(t, [list(c) for c in COMPONENTS])
        t.setMinimumHeight(360)
        self.lay.addWidget(t)
        self.engine = QLabel("")
        self.engine.setObjectName("muted")
        self.engine.setWordWrap(True)
        self.lay.addWidget(self.engine)

    def refresh(self):
        es = self.win.engine_status
        if es:
            self.engine.setText(f"{tr('engine')}: {es.version or es.error}")
