"""Detection of removable storage (USB keys, USB hard drives, SD cards).

Windows implementation uses only documented, read-only Win32 APIs:
  GetLogicalDrives, GetDriveTypeW, GetVolumeInformationW, GetDiskFreeSpaceExW,
  and IOCTL_STORAGE_QUERY_PROPERTY (to recognise USB hard drives, which Windows
  reports as DRIVE_FIXED). Nothing on the drive is ever opened for execution.
"""
from __future__ import annotations

import os
import string
import sys
from dataclasses import dataclass
from typing import Protocol

DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
BUS_TYPE_USB = 7
BUS_TYPE_SD = 12
BUS_TYPE_MMC = 13


@dataclass(frozen=True)
class DriveInfo:
    root: str                 # "E:\\" on Windows, mount point elsewhere
    label: str
    filesystem: str
    total_bytes: int
    free_bytes: int
    bus: str = "usb"          # "usb" | "sd" | "removable"

    @property
    def display_name(self) -> str:
        return f"{self.label or 'Disque amovible'} ({self.root.rstrip(chr(92))})"

    @property
    def size_text(self) -> str:
        return human_size(self.total_bytes)


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if size < 1024 or unit == "To":
            return f"{size:.1f} {unit}" if unit != "o" else f"{int(size)} o"
        size /= 1024
    return f"{n} o"


class DriveProvider(Protocol):
    def removable_drives(self) -> list[DriveInfo]: ...


# ------------------------------------------------------------------------- Windows
class WindowsDriveProvider:
    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.ctypes, self.wintypes = ctypes, wintypes
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k32.SetErrorMode(0x0001 | 0x8000)   # no "insert a disk" popups for empty readers

    def _bus_type(self, letter: str) -> int | None:
        ctypes, wt = self.ctypes, self.wintypes

        class STORAGE_PROPERTY_QUERY(ctypes.Structure):
            _fields_ = [("PropertyId", wt.DWORD), ("QueryType", wt.DWORD), ("Extra", ctypes.c_ubyte * 1)]

        class STORAGE_DEVICE_DESCRIPTOR(ctypes.Structure):
            _fields_ = [("Version", wt.DWORD), ("Size", wt.DWORD), ("DeviceType", ctypes.c_ubyte),
                        ("DeviceTypeModifier", ctypes.c_ubyte), ("RemovableMedia", ctypes.c_ubyte),
                        ("CommandQueueing", ctypes.c_ubyte), ("VendorIdOffset", wt.DWORD),
                        ("ProductIdOffset", wt.DWORD), ("ProductRevisionOffset", wt.DWORD),
                        ("SerialNumberOffset", wt.DWORD), ("BusType", wt.DWORD),
                        ("RawPropertiesLength", wt.DWORD), ("RawDeviceProperties", ctypes.c_ubyte * 1)]

        self.k32.CreateFileW.restype = wt.HANDLE
        h = self.k32.CreateFileW(f"\\\\.\\{letter}:", 0, 3, None, 3, 0, None)  # no read access needed
        if h in (None, wt.HANDLE(-1).value):
            return None
        try:
            q = STORAGE_PROPERTY_QUERY(0, 0)
            d = STORAGE_DEVICE_DESCRIPTOR()
            ret = wt.DWORD()
            ok = self.k32.DeviceIoControl(wt.HANDLE(h), 0x002D1400, ctypes.byref(q), ctypes.sizeof(q),
                                          ctypes.byref(d), ctypes.sizeof(d), ctypes.byref(ret), None)
            return d.BusType if ok else None
        finally:
            self.k32.CloseHandle(wt.HANDLE(h))

    def _info(self, root: str, bus: str) -> DriveInfo | None:
        ctypes = self.ctypes
        label = ctypes.create_unicode_buffer(261)
        fs = ctypes.create_unicode_buffer(261)
        if not self.k32.GetVolumeInformationW(root, label, 261, None, None, None, fs, 261):
            return None                           # card reader without media
        free, total = ctypes.c_ulonglong(), ctypes.c_ulonglong()
        if not self.k32.GetDiskFreeSpaceExW(root, ctypes.byref(free), ctypes.byref(total), None):
            total.value = free.value = 0
        return DriveInfo(root, label.value, fs.value, total.value, free.value, bus)

    def removable_drives(self) -> list[DriveInfo]:
        mask = self.k32.GetLogicalDrives()
        out = []
        for i, letter in enumerate(string.ascii_uppercase):
            if not mask & (1 << i):
                continue
            root = f"{letter}:\\"
            dtype = self.k32.GetDriveTypeW(root)
            bus = None
            if dtype == DRIVE_REMOVABLE:
                bt = self._bus_type(letter)
                bus = "sd" if bt in (BUS_TYPE_SD, BUS_TYPE_MMC) else "usb" if bt == BUS_TYPE_USB else "removable"
            elif dtype == DRIVE_FIXED and letter != "C" and self._bus_type(letter) == BUS_TYPE_USB:
                bus = "usb"                       # external USB hard drive
            if bus:
                info = self._info(root, bus)
                if info:
                    out.append(info)
        return out


# ------------------------------------------------------------------------- Linux (dev)
class LinuxDriveProvider:
    MEDIA_PREFIXES = ("/media/", "/run/media/", "/mnt/usb")

    def removable_drives(self) -> list[DriveInfo]:
        out = []
        try:
            with open("/proc/mounts", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            return out
        for line in lines:
            parts = line.split()
            if len(parts) < 3:
                continue
            mnt = parts[1].replace("\\040", " ")
            if not mnt.startswith(self.MEDIA_PREFIXES):
                continue
            try:
                st = os.statvfs(mnt)
            except OSError:
                continue
            out.append(DriveInfo(mnt, os.path.basename(mnt), parts[2],
                                 st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize, "usb"))
        return out


def default_provider() -> DriveProvider:
    return WindowsDriveProvider() if sys.platform == "win32" else LinuxDriveProvider()
