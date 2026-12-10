"""Application services: the ONLY layer the GUI talks to.

It wires the real components together (ClamAV, YARA, quarantine, SQLite, real-time
monitor, USB watcher, updaters, reports) and records every action in the database.
Callbacks from background threads are plain Python callables; the GUI turns them
into Qt signals.
"""
from __future__ import annotations

import logging
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from doubaj.core.config import AppPaths, Settings, app_dir
from doubaj.core.logging_setup import setup_logging
from doubaj.core.models import FileResult, ScanType, Verdict
from doubaj.database.db import Database
from doubaj.detection.yara_engine import YaraEngine
from doubaj.quarantine.vault import QuarantineVault
from doubaj.realtime.monitor import RealtimeEvent, RealtimeMonitor, RealtimePolicy
from doubaj.reports.exporter import export_csv, export_pdf
from doubaj.scanner.clamav_engine import (EXE, ClamdBackend, EngineUnavailable, find_clamav_dir,
                                          open_engine)
from doubaj.scanner.clamd_manager import ClamdManager
from doubaj.scanner.scan_job import ScanJob
from doubaj.scanner.targets import targets_for
from doubaj.updater import freshclam
from doubaj.updater.yara_rules import YaraRuleUpdater
from doubaj.usb.drives import DriveInfo, DriveProvider
from doubaj.usb.watcher import UsbWatcher, scan_drive

log = logging.getLogger("doubaj.services")


@dataclass
class EngineStatus:
    available: bool
    backend: str = ""
    version: str = ""
    db_version: str | None = None
    db_date: str | None = None
    error: str = ""
    yara_rules: int = 0


class AppService:
    def __init__(self, paths: AppPaths, settings: Settings | None = None, *,
                 clamd_unix_socket: str | None = None, usb_provider: DriveProvider | None = None):
        self.paths = paths.ensure()
        setup_logging(paths.log_dir)
        self.settings = settings or Settings.load(paths.settings_file)
        self.db = Database(paths.database_file)
        self.vault = QuarantineVault(paths.quarantine_dir)
        self.yara = YaraEngine([app_dir() / "engines" / "yara-rules", paths.yara_rules_dir])
        self.yara.load()
        self._unix_socket = clamd_unix_socket
        self._engine = None
        self._clamd: ClamdManager | None = None
        self.realtime: RealtimeMonitor | None = None
        self.usb = UsbWatcher(usb_provider) if usb_provider is not None else None
        self._usb_provider = usb_provider

    # ------------------------------------------------------------------ engine
    @property
    def clamav_db_dir(self) -> Path:
        return Path(self.settings.clamav_db_dir) if self.settings.clamav_db_dir else self.paths.clamav_db_dir

    def engine(self):
        """Return a working ClamAV backend (starting the bundled clamd if needed)."""
        if self._engine is not None and (not isinstance(self._engine, ClamdBackend) or self._engine.ping()):
            return self._engine
        s = self.settings
        if s.prefer_clamd:
            d = ClamdBackend(s.clamd_host, s.clamd_port, self._unix_socket)
            if d.ping():
                self._engine = d
                return d
            bindir = find_clamav_dir(s.clamav_dir, app_dir())
            if bindir is not None:
                mgr = ClamdManager.from_dir(bindir, self.clamav_db_dir, self.paths.data_dir / "clamd",
                                            host=s.clamd_host, port=s.clamd_port,
                                            max_file_size_mb=s.max_file_size_mb)
                if mgr is not None:
                    try:
                        self._engine = mgr.ensure_running()
                        self._clamd = mgr
                        return self._engine
                    except RuntimeError as e:
                        log.warning("clamd indisponible: %s", e)
        self._engine = open_engine(clamav_dir=s.clamav_dir, db_dir=str(self.clamav_db_dir),
                                   app_dir=app_dir(), prefer_clamd=False, scan_archives=s.scan_archives)
        return self._engine

    def engine_status(self) -> EngineStatus:
        try:
            e = self.engine()
            info = e.info()
            return EngineStatus(True, info.backend, info.version, info.db_version, info.db_date,
                                yara_rules=self.yara.rule_count)
        except (EngineUnavailable, OSError, RuntimeError) as ex:
            return EngineStatus(False, error=str(ex), yara_rules=self.yara.rule_count)

    # ------------------------------------------------------------------ scans
    def create_scan(self, scan_type: ScanType, custom_targets: list[str] | None = None, *,
                    on_progress=None, on_result: Callable[[FileResult], None] | None = None) -> tuple[ScanJob, int]:
        engine = self.engine()
        targets = targets_for(scan_type, custom_targets)
        scan_id = self.db.start_scan(scan_type, [str(t) for t in targets], engine=engine.name)

        def _on_result(r: FileResult):
            if r.verdict != Verdict.CLEAN:
                self.db.add_result(scan_id, r, source=scan_type.value)
            if on_result:
                on_result(r)
        job = ScanJob(engine, scan_type, targets, exclusions=self.settings.exclusions,
                      max_file_size_mb=self.settings.max_file_size_mb,
                      extra_detectors=[self.yara.as_detector()],
                      on_progress=on_progress, on_result=_on_result)
        return job, scan_id

    def finish_scan(self, scan_id: int, job: ScanJob) -> None:
        self.db.finish_scan(scan_id, job.summary)
        self.db.log_action("scan", ", ".join(job.summary.targets)[:500],
                           f"{job.summary.state}: {job.summary.files_scanned} fichiers, "
                           f"{len(job.summary.threats)} menaces")

    # ------------------------------------------------------------------ threats / quarantine
    def open_threats(self) -> list[dict]:
        return self.db.threats("detected")

    def quarantine_threat(self, threat_id: int, *, confirmed: bool) -> str:
        if not confirmed:
            raise PermissionError("confirmation requise")
        t = next((x for x in self.db.threats() if x["id"] == threat_id), None)
        if t is None:
            raise KeyError(threat_id)
        item = self.vault.quarantine(t["path"], t["name"], t["engine"])
        self.db.set_threat_status(threat_id, "quarantined", item.id)
        self.db.log_action("quarantine", t["path"], t["name"], user_confirmed=True)
        return item.id

    def mark_false_positive(self, threat_id: int) -> None:
        self.db.set_threat_status(threat_id, "false_positive")
        self.db.log_action("false_positive", str(threat_id), "", user_confirmed=True)

    def ignore_threat(self, threat_id: int) -> None:
        self.db.set_threat_status(threat_id, "ignored")
        self.db.log_action("ignore", str(threat_id), "", user_confirmed=True)

    def _threat_for_qid(self, qid: str) -> dict | None:
        return next((t for t in self.db.threats() if t["quarantine_id"] == qid), None)

    def restore(self, item_id: str, *, confirmed: bool, destination: str | None = None) -> Path:
        dest = self.vault.restore(item_id, confirm=confirmed, destination=destination)
        t = self._threat_for_qid(item_id)
        if t:
            self.db.set_threat_status(t["id"], "restored")
        self.db.log_action("restore", str(dest), item_id, user_confirmed=True)
        return dest

    def delete_quarantined(self, item_id: str, *, confirmed: bool) -> None:
        item = self.vault.get(item_id)
        self.vault.delete(item_id, confirm=confirmed)
        t = self._threat_for_qid(item_id)
        if t:
            self.db.set_threat_status(t["id"], "deleted")
        self.db.log_action("delete", item.original_path, item.threat_name, user_confirmed=True)

    # ------------------------------------------------------------------ real-time
    def start_realtime(self, folders: list[str], on_alert: Callable[[RealtimeEvent], None] | None = None) -> None:
        self.stop_realtime()

        def _alert(ev: RealtimeEvent):
            tid = self.db.add_threat(ev.result, source="realtime")
            if ev.action == "quarantined":
                self.db.set_threat_status(tid, "quarantined", ev.quarantine_id)
                self.db.log_action("quarantine_auto", ev.result.path, ev.result.detections[0].name)
            elif ev.action == "quarantine_failed":
                self.db.log_error("realtime", ev.detail)
            if on_alert:
                on_alert(ev)
        self.realtime = RealtimeMonitor(
            self.engine(), [Path(f) for f in folders], vault=self.vault,
            policy=RealtimePolicy(auto_quarantine=self.settings.realtime_auto_quarantine,
                                  max_file_size_mb=self.settings.max_file_size_mb,
                                  exclusions=self.settings.exclusions),
            extra_detectors=[self.yara.as_detector()], on_alert=_alert,
            ignore_dirs=[self.paths.data_dir])
        self.realtime.start()
        self.settings.realtime_enabled = True
        self.db.log_action("realtime_on", ", ".join(folders))

    def stop_realtime(self) -> None:
        if self.realtime is not None:
            self.realtime.stop()
            self.realtime = None
            self.settings.realtime_enabled = False
            self.db.log_action("realtime_off", "")

    def default_realtime_folders(self) -> list[str]:
        home = Path.home()
        return [str(p) for p in (home / "Downloads", home / "Desktop", home / "Documents") if p.is_dir()]

    # ------------------------------------------------------------------ USB
    def start_usb(self, on_inserted=None, on_removed=None) -> UsbWatcher:
        if self.usb is None:
            self.usb = UsbWatcher(self._usb_provider)
        self.usb.on_inserted, self.usb.on_removed = on_inserted, on_removed
        self.usb.start()
        return self.usb

    def stop_usb(self) -> None:
        if self.usb:
            self.usb.stop()

    def scan_usb(self, drive: DriveInfo, on_progress=None):
        scan_id = self.db.start_scan(ScanType.USB, [drive.root], engine=self.engine().name)
        summary, finding = scan_drive(self.engine(), drive, on_progress=on_progress,
                                      exclusions=self.settings.exclusions,
                                      max_file_size_mb=self.settings.max_file_size_mb,
                                      extra_detectors=[self.yara.as_detector()],
                                      on_result=lambda r: self.db.add_result(scan_id, r, source="usb"))
        if finding:
            self.db.add_threat(finding.as_result(), source="usb", scan_id=scan_id)
        self.db.finish_scan(scan_id, summary)
        return summary

    # ------------------------------------------------------------------ updates
    def update_clamav(self) -> freshclam.FreshclamResult:
        bindir = find_clamav_dir(self.settings.clamav_dir, app_dir())
        exe = (bindir / f"freshclam{EXE}") if bindir else None
        if exe is None or not exe.is_file():
            exe_s = shutil.which("freshclam")
            exe = Path(exe_s) if exe_s else None
        if exe is None:
            r = freshclam.FreshclamResult(False, errors=["freshclam introuvable"])
        else:
            conf = freshclam.write_config(self.paths.data_dir / "freshclam.conf", self.clamav_db_dir,
                                          self.paths.log_dir / "freshclam.log")
            r = freshclam.run_freshclam(str(exe), conf)
        self.db.log_update("clamav", r.success, r.version_text, r.message)
        if r.success and isinstance(self._engine, ClamdBackend):
            try:
                self._engine.reload()
            except Exception as e:      # reload failure is logged, not fatal
                self.db.log_error("updater", f"clamd RELOAD: {e}")
        return r

    def update_yara(self, base_url: str | None = None, **kw):
        url = base_url if base_url is not None else self.db.get_setting("yara_update_url", "")
        r = YaraRuleUpdater(self.paths.yara_rules_dir, url, **kw).update()
        self.db.log_update("yara", r.success, str(r.version or ""), r.message)
        if r.success and r.files:
            self.yara.load()
        return r

    # ------------------------------------------------------------------ reports / settings
    def export_csv(self, out_dir: Path) -> list[Path]:
        files = export_csv(self.db, out_dir)
        self.db.log_action("export_csv", str(out_dir))
        return files

    def export_pdf(self, path: Path) -> Path:
        p = export_pdf(self.db, path, language=self.settings.language)
        self.db.log_action("export_pdf", str(path))
        return p

    def save_settings(self) -> None:
        self.settings.save(self.paths.settings_file)

    def stats(self) -> dict:
        s = self.db.stats()
        s["quarantine_items"] = len(self.vault.items())
        s["realtime"] = self.realtime is not None and self.realtime.running
        return s

    def shutdown(self) -> None:
        self.stop_realtime()
        self.stop_usb()
        if self._clamd:
            self._clamd.stop()
        self.db.close()
