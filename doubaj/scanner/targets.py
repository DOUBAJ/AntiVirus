"""Scan targets: what quick / full / custom scans look at, and safe file enumeration."""
from __future__ import annotations

import fnmatch
import os
import stat
import string
import sys
from pathlib import Path
from typing import Iterator

from doubaj.core.models import ScanType

IS_WINDOWS = sys.platform == "win32"
FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def quick_scan_targets() -> list[Path]:
    """Places malware most often lands or persists on Windows (user + common dirs)."""
    if not IS_WINDOWS:
        home = Path.home()
        return [p for p in (home / "Downloads", home / "Desktop", Path("/tmp")) if p.exists()]
    env = os.environ
    user = Path(env.get("USERPROFILE", str(Path.home())))
    appdata = Path(env.get("APPDATA", user / "AppData" / "Roaming"))
    local = Path(env.get("LOCALAPPDATA", user / "AppData" / "Local"))
    progdata = Path(env.get("PROGRAMDATA", r"C:\ProgramData"))
    windir = Path(env.get("WINDIR", r"C:\Windows"))
    candidates = [
        user / "Downloads", user / "Desktop", user / "Documents",
        Path(env.get("TEMP", local / "Temp")),
        windir / "Temp",
        appdata / r"Microsoft\Windows\Start Menu\Programs\Startup",
        progdata / r"Microsoft\Windows\Start Menu\Programs\Startup",
        local / r"Microsoft\Windows\INetCache",
        appdata, local / "Programs", progdata,
    ]
    seen, out = set(), []
    for c in candidates:
        key = str(c).lower()
        if key not in seen and c.exists():
            seen.add(key)
            out.append(c)
    return out


def fixed_drives() -> list[Path]:
    if not IS_WINDOWS:
        return [Path("/")]
    import ctypes
    DRIVE_FIXED = 3
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    drives = []
    for i, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << i):
            root = f"{letter}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) == DRIVE_FIXED:
                drives.append(Path(root))
    return drives


def targets_for(scan_type: ScanType, custom: list[str] | None = None) -> list[Path]:
    if scan_type == ScanType.QUICK:
        return quick_scan_targets()
    if scan_type == ScanType.FULL:
        return [Path(p) for p in custom] if custom else fixed_drives()
    return [Path(p) for p in (custom or [])]


def _is_reparse_point(entry: os.DirEntry) -> bool:
    try:
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT) or stat.S_ISLNK(st.st_mode)


def is_excluded(path: str, exclusions: list[str]) -> bool:
    norm = os.path.normcase(os.path.abspath(path))
    for ex in exclusions:
        e = os.path.normcase(os.path.abspath(ex)) if not any(c in ex for c in "*?[") else os.path.normcase(ex)
        if norm == e or norm.startswith(e.rstrip("\\/") + os.sep) or fnmatch.fnmatch(norm, e):
            return True
    return False


def iter_files(roots: list[Path], exclusions: list[str] | None = None,
               on_error=None) -> Iterator[str]:
    """Yield regular files under roots. Never follows symlinks/junctions (avoids loops
    and escaping the chosen folder). Unreadable folders are reported via on_error."""
    exclusions = exclusions or []
    for root in roots:
        root_s = str(root)
        if is_excluded(root_s, exclusions):
            continue
        if os.path.isfile(root_s):
            yield root_s
            continue
        stack = [root_s]
        while stack:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    entries = list(it)
            except OSError as e:
                if on_error:
                    on_error(d, e)
                continue
            for entry in entries:
                if is_excluded(entry.path, exclusions) or _is_reparse_point(entry):
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        yield entry.path
                except OSError as e:
                    if on_error:
                        on_error(entry.path, e)
