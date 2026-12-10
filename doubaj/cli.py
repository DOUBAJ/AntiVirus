"""Command-line entry point (useful for testing and scripting).

    python -m doubaj.cli engine-info
    python -m doubaj.cli scan PATH [PATH ...]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from doubaj.core.config import AppPaths, Settings, app_dir, default_data_dir
from doubaj.core.models import ScanType, Verdict
from doubaj.scanner.clamav_engine import EngineUnavailable, open_engine
from doubaj.scanner.scan_job import ScanJob


def _engine(args, settings: Settings, paths: AppPaths):
    return open_engine(clamav_dir=settings.clamav_dir,
                       db_dir=args.database or settings.clamav_db_dir or str(paths.clamav_db_dir),
                       app_dir=app_dir(), clamd_host=settings.clamd_host,
                       clamd_port=settings.clamd_port, clamd_unix_socket=args.clamd_socket,
                       prefer_clamd=not args.no_clamd, scan_archives=settings.scan_archives)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="doubaj")
    p.add_argument("--database", help="ClamAV signature directory")
    p.add_argument("--clamd-socket", help="Unix socket for clamd (non-Windows)")
    p.add_argument("--no-clamd", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("engine-info")
    sc = sub.add_parser("scan")
    sc.add_argument("paths", nargs="+")
    args = p.parse_args(argv)

    paths = AppPaths(default_data_dir()).ensure()
    settings = Settings.load(paths.settings_file)
    try:
        engine = _engine(args, settings, paths)
    except EngineUnavailable as e:
        print(f"ERREUR moteur: {e}", file=sys.stderr)
        return 2
    if args.cmd == "engine-info":
        i = engine.info()
        print(f"{i.backend}: {i.version}")
        return 0
    job = ScanJob(engine, ScanType.CUSTOM, [Path(x) for x in args.paths],
                  exclusions=settings.exclusions, max_file_size_mb=settings.max_file_size_mb,
                  on_result=lambda r: r.verdict != Verdict.CLEAN and print(
                      f"[{r.verdict.value.upper()}] {r.path} "
                      f"{', '.join(d.name for d in r.detections) or (r.error or '')}"))
    s = job.run()
    print(f"\n{s.files_scanned} fichiers analysés, {len(s.threats)} menaces, "
          f"{len(s.errors)} erreurs, {len(s.skipped)} ignorés, {s.duration:.1f}s ({s.state})")
    return 1 if s.threats else 0


if __name__ == "__main__":
    sys.exit(main())
