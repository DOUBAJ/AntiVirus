"""Quarantine vault.

How a file is isolated:
  1. The original is read and written to <vault>/<id>.dqf, encoded with a random
     per-item XOR key behind a "DOUBAJQ1" header. The stored copy has no extension, is
     not executable, and no longer contains the malware bytes (so neither Windows nor
     other antivirus products will run or re-detect it).
  2. The copy is decoded back and its SHA-256 compared with the original's.
  3. Only then is the original deleted. If deletion fails (file locked), the vault copy
     is removed and the operation reports an error: the file is never "half" quarantined.

Metadata (<id>.json): original path, SHA-256, size, date, threat name, engine.
Restore and permanent delete require an explicit `confirm=True` (the GUI asks the user).
Restore verifies the SHA-256 again, so a tampered vault entry is refused.

Permissions:
  * Windows: the vault folder's inherited ACL is removed and replaced by
    Full Control for the current user, SYSTEM and Administrators only (icacls).
  * POSIX: 0700 on the folder, 0600 on the files.
Limitation (documented): a process running as the *same* user can still reach the folder.
Full isolation from same-user processes requires the vault to be owned by a SYSTEM
service (planned as an option, see documentation/LIMITATIONS.md).
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from doubaj.core.hashing import sha256_file

log = logging.getLogger("doubaj.quarantine")

MAGIC = b"DOUBAJQ1"
KEY_LEN = 32
CHUNK = 1024 * 1024
IS_WINDOWS = sys.platform == "win32"


class QuarantineError(Exception):
    pass


class ConfirmationRequired(QuarantineError):
    """Raised when a destructive action is attempted without user confirmation."""


@dataclass
class QuarantineItem:
    id: str
    original_path: str
    sha256: str
    size: int
    quarantined_at: str            # ISO-8601 UTC
    threat_name: str
    engine: str
    stored_file: str

    @property
    def quarantined_datetime(self) -> datetime:
        return datetime.fromisoformat(self.quarantined_at)


def _xor(data: bytes, key: bytes, offset: int) -> bytes:
    k = len(key)
    rot = offset % k
    kk = (key[rot:] + key[:rot]) * (len(data) // k + 1)
    return bytes(a ^ b for a, b in zip(data, kk[: len(data)])) if len(data) < 4096 else \
        (int.from_bytes(data, "little") ^ int.from_bytes(kk[: len(data)], "little")).to_bytes(len(data), "little")


def system_roots() -> list[str]:
    if IS_WINDOWS:
        env = os.environ
        roots = [env.get("WINDIR", r"C:\Windows"), env.get("ProgramFiles", r"C:\Program Files"),
                 env.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
        return [os.path.normcase(r) for r in roots if r]
    return ["/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/boot", "/System"]


def is_system_path(path: str, roots: list[str] | None = None) -> bool:
    p = os.path.normcase(os.path.abspath(path))
    for r in roots if roots is not None else system_roots():
        r = os.path.normcase(os.path.abspath(r)).rstrip("\\/")
        if p == r or p.startswith(r + os.sep):
            return True
    return False


def protect_directory(path: Path) -> bool:
    """Restrict the vault folder to the current user, SYSTEM and Administrators."""
    try:
        if IS_WINDOWS:
            user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".lstrip("\\")
            cmd = ["icacls", str(path), "/inheritance:r",
                   "/grant:r", f"{user}:(OI)(CI)F",
                   "/grant:r", "*S-1-5-18:(OI)(CI)F",        # SYSTEM
                   "/grant:r", "*S-1-5-32-544:(OI)(CI)F"]    # Administrators
            r = subprocess.run(cmd, capture_output=True, text=True, creationflags=0x08000000)
            if r.returncode != 0:
                log.warning("icacls failed: %s", r.stderr or r.stdout)
                return False
            return True
        os.chmod(path, 0o700)
        return True
    except OSError as e:
        log.warning("cannot protect %s: %s", path, e)
        return False


class QuarantineVault:
    def __init__(self, directory: Path, system_roots_override: list[str] | None = None):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._system_roots = system_roots_override
        self.protected = protect_directory(self.dir)

    # ------------------------------------------------------------- helpers
    def _meta_path(self, item_id: str) -> Path:
        return self.dir / f"{item_id}.json"

    def _data_path(self, item_id: str) -> Path:
        return self.dir / f"{item_id}.dqf"

    def _write_meta(self, item: QuarantineItem) -> None:
        mp = self._meta_path(item.id)
        tmp = mp.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(item), ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, mp)
        if not IS_WINDOWS:
            os.chmod(mp, 0o600)

    def _decode_to(self, item: QuarantineItem, dest: Path) -> str:
        """Decode a vault entry into dest; return SHA-256 of the decoded bytes."""
        import hashlib
        h = hashlib.sha256()
        with open(self._data_path(item.id), "rb") as src:
            if src.read(len(MAGIC)) != MAGIC:
                raise QuarantineError("en-tête de quarantaine invalide (fichier altéré)")
            key = src.read(KEY_LEN)
            off = 0
            with open(dest, "xb") as out:
                while block := src.read(CHUNK):
                    plain = _xor(block, key, off)
                    off += len(block)
                    h.update(plain)
                    out.write(plain)
        return h.hexdigest()

    # ------------------------------------------------------------- public API
    def quarantine(self, path: str, threat_name: str, engine: str, *,
                   allow_system: bool = False) -> QuarantineItem:
        src = Path(path)
        if not allow_system and is_system_path(str(src), self._system_roots):
            raise QuarantineError(f"fichier système protégé, action manuelle requise: {src}")
        if not src.is_file() or src.is_symlink():
            raise QuarantineError(f"fichier introuvable ou non régulier: {src}")
        item_id = uuid.uuid4().hex
        data_path = self._data_path(item_id)
        key = secrets.token_bytes(KEY_LEN)
        import hashlib
        h = hashlib.sha256()
        size = 0
        try:
            with open(src, "rb") as f, open(data_path, "xb") as out:
                out.write(MAGIC + key)
                while block := f.read(CHUNK):
                    h.update(block)
                    out.write(_xor(block, key, size))
                    size += len(block)
                out.flush()
                os.fsync(out.fileno())
        except OSError as e:
            data_path.unlink(missing_ok=True)
            raise QuarantineError(f"lecture impossible ({e.strerror or e}): {src}") from e
        if not IS_WINDOWS:
            os.chmod(data_path, 0o600)
        digest = h.hexdigest()
        item = QuarantineItem(item_id, str(src.resolve()), digest, size,
                              datetime.now(timezone.utc).isoformat(timespec="seconds"),
                              threat_name, engine, data_path.name)
        # verify the stored copy before touching the original
        check = self.dir / f"{item_id}.verify"
        try:
            if self._decode_to(item, check) != digest:
                raise QuarantineError("vérification de la copie échouée")
        except Exception:
            data_path.unlink(missing_ok=True)
            raise
        finally:
            check.unlink(missing_ok=True)
        try:
            os.remove(src)
        except OSError as e:
            data_path.unlink(missing_ok=True)
            raise QuarantineError(f"suppression de l'original impossible (fichier verrouillé ?): "
                                  f"{e.strerror or e}") from e
        self._write_meta(item)
        log.info("quarantined %s (%s) as %s", src, threat_name, item_id)
        return item

    def items(self) -> list[QuarantineItem]:
        out = []
        for mp in sorted(self.dir.glob("*.json")):
            try:
                raw = json.loads(mp.read_text(encoding="utf-8"))
                out.append(QuarantineItem(**raw))
            except (OSError, ValueError, TypeError) as e:
                log.warning("bad quarantine metadata %s: %s", mp, e)
        return sorted(out, key=lambda i: i.quarantined_at, reverse=True)

    def get(self, item_id: str) -> QuarantineItem:
        if not item_id.isalnum():
            raise QuarantineError("identifiant invalide")
        try:
            return QuarantineItem(**json.loads(self._meta_path(item_id).read_text(encoding="utf-8")))
        except FileNotFoundError:
            raise QuarantineError(f"élément introuvable: {item_id}") from None

    def restore(self, item_id: str, *, confirm: bool = False,
                destination: str | None = None, allow_system: bool = False) -> Path:
        """Restore to the original path (or `destination`). Never overwrites a file and
        never writes into system folders (the metadata file could have been altered)."""
        if not confirm:
            raise ConfirmationRequired("la restauration nécessite la confirmation de l'utilisateur")
        item = self.get(item_id)
        dest = Path(destination or item.original_path)
        if not dest.is_absolute():
            raise QuarantineError("chemin de restauration non absolu refusé")
        if not allow_system and is_system_path(str(dest), self._system_roots):
            raise QuarantineError(f"restauration dans un dossier système refusée: {dest}")
        if dest.exists():
            raise QuarantineError(f"un fichier existe déjà à cet emplacement: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".doubaj-restore")
        try:
            digest = self._decode_to(item, tmp)
            if digest != item.sha256:
                raise QuarantineError("SHA-256 différent: l'élément de quarantaine a été modifié, restauration refusée")
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)
        self._data_path(item.id).unlink(missing_ok=True)
        self._meta_path(item.id).unlink(missing_ok=True)
        log.info("restored %s to %s", item.id, dest)
        return dest

    def delete(self, item_id: str, *, confirm: bool = False) -> None:
        if not confirm:
            raise ConfirmationRequired("la suppression définitive nécessite la confirmation de l'utilisateur")
        item = self.get(item_id)
        self._data_path(item.id).unlink(missing_ok=True)
        self._meta_path(item.id).unlink(missing_ok=True)
        log.info("permanently deleted quarantine item %s (%s)", item.id, item.original_path)
