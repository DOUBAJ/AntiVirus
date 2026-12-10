"""Phase 4: real quarantine (isolate, hash, restore, delete with confirmation)."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from doubaj.core.models import Verdict
from doubaj.quarantine.vault import (MAGIC, ConfirmationRequired, QuarantineError,
                                     QuarantineVault, is_system_path)
from tests.conftest import requires_clamd
from tests.eicar import EICAR, EICAR_SHA256


@pytest.fixture
def vault(tmp_path):
    return QuarantineVault(tmp_path / "vault", system_roots_override=[str(tmp_path / "Windows")])


@pytest.fixture
def infected(tmp_path):
    d = tmp_path / "Téléchargements"
    d.mkdir()
    p = d / "facture.pdf.exe"
    p.write_bytes(EICAR)
    return p


def test_quarantine_moves_and_hashes(vault, infected):
    item = vault.quarantine(str(infected), "Win.Test.EICAR_HDB-1", "ClamAV")
    assert not infected.exists()
    assert item.sha256 == EICAR_SHA256 and item.size == 68
    assert item.original_path == str(infected.resolve())
    assert item.threat_name == "Win.Test.EICAR_HDB-1" and item.engine == "ClamAV"
    assert item.quarantined_datetime.tzinfo is not None
    listed = vault.items()
    assert [i.id for i in listed] == [item.id]


def test_stored_copy_is_neutralised(vault, infected):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    stored = vault.dir / item.stored_file
    raw = stored.read_bytes()
    assert raw.startswith(MAGIC)
    assert EICAR not in raw and b"EICAR-STANDARD" not in raw
    assert stored.suffix == ".dqf"
    if os.name != "nt":
        assert not (stored.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        assert stat.S_IMODE(stored.stat().st_mode) == 0o600
        assert stat.S_IMODE(vault.dir.stat().st_mode) == 0o700
    assert vault.protected


@requires_clamd
def test_vault_not_redetected_by_clamav(clamd_server, vault, infected):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    r = clamd_server.scan_stream(str(vault.dir / item.stored_file))
    assert r.verdict == Verdict.CLEAN


def test_restore_requires_confirmation(vault, infected):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    with pytest.raises(ConfirmationRequired):
        vault.restore(item.id)
    assert not infected.exists() and vault.items()


def test_restore_is_byte_identical(vault, infected):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    dest = vault.restore(item.id, confirm=True)
    assert dest == infected.resolve() and infected.read_bytes() == EICAR
    assert vault.items() == []
    assert list(vault.dir.iterdir()) == []


def test_restore_recreates_missing_folder(vault, infected):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    infected.parent.rmdir()
    vault.restore(item.id, confirm=True)
    assert infected.read_bytes() == EICAR


def test_restore_never_overwrites(vault, infected, tmp_path):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    infected.write_text("nouveau fichier de l'utilisateur")
    with pytest.raises(QuarantineError):
        vault.restore(item.id, confirm=True)
    assert infected.read_text() == "nouveau fichier de l'utilisateur"
    other = tmp_path / "restauré.bin"
    vault.restore(item.id, confirm=True, destination=str(other))
    assert other.read_bytes() == EICAR


def test_tampered_entry_refused(vault, infected):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    stored = vault.dir / item.stored_file
    data = bytearray(stored.read_bytes())
    data[-1] ^= 0xFF
    stored.write_bytes(bytes(data))
    with pytest.raises(QuarantineError, match="SHA-256"):
        vault.restore(item.id, confirm=True)
    assert not infected.exists()
    assert not list(infected.parent.glob("*.doubaj-restore"))


def test_metadata_tamper_path_rejected(vault, infected):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    with pytest.raises(QuarantineError):
        vault.get("../" + item.id)


def test_delete_requires_confirmation(vault, infected):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    with pytest.raises(ConfirmationRequired):
        vault.delete(item.id)
    assert len(vault.items()) == 1
    vault.delete(item.id, confirm=True)
    assert vault.items() == [] and list(vault.dir.iterdir()) == []


def test_missing_file(vault, tmp_path):
    with pytest.raises(QuarantineError):
        vault.quarantine(str(tmp_path / "absent.exe"), "x", "ClamAV")
    assert vault.items() == []


def test_symlink_not_followed(vault, tmp_path):
    target = tmp_path / "vrai_document.docx"
    target.write_text("document important")
    link = tmp_path / "lien.exe"
    try:
        os.symlink(target, link)
    except OSError:
        pytest.skip("symlink non disponible")
    with pytest.raises(QuarantineError):
        vault.quarantine(str(link), "x", "ClamAV")
    assert target.read_text() == "document important"


def test_system_file_refused_without_override(vault, tmp_path):
    sysdir = tmp_path / "Windows" / "System32"
    sysdir.mkdir(parents=True)
    f = sysdir / "kernel32.dll"
    f.write_bytes(EICAR)
    with pytest.raises(QuarantineError, match="système"):
        vault.quarantine(str(f), "x", "ClamAV")
    assert f.exists()
    vault.quarantine(str(f), "x", "ClamAV", allow_system=True)
    assert not f.exists()


def test_is_system_path():
    roots = [os.path.abspath("/fake/Windows")]
    assert is_system_path("/fake/Windows/System32/x.dll", roots)
    assert not is_system_path("/fake/WindowsApps/x.dll", roots)


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="test POSIX (non applicable sous Windows ou en root)")
def test_unreadable_file_left_untouched(vault, tmp_path):
    p = tmp_path / "verrouillé.exe"
    p.write_bytes(EICAR)
    p.chmod(0)
    try:
        with pytest.raises(QuarantineError):
            vault.quarantine(str(p), "x", "ClamAV")
    finally:
        p.chmod(0o600)
    assert p.read_bytes() == EICAR and vault.items() == []
    assert not list(vault.dir.glob("*.dqf"))


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="test POSIX (non applicable sous Windows ou en root)")
def test_undeletable_original_rolls_back(vault, tmp_path):
    d = tmp_path / "lecture_seule"
    d.mkdir()
    p = d / "x.exe"
    p.write_bytes(EICAR)
    d.chmod(0o500)   # file readable but cannot be removed from the folder
    try:
        with pytest.raises(QuarantineError, match="verrouillé"):
            vault.quarantine(str(p), "x", "ClamAV")
    finally:
        d.chmod(0o700)
    assert p.read_bytes() == EICAR
    assert vault.items() == [] and not list(vault.dir.glob("*.dqf"))


def test_large_file_roundtrip(vault, tmp_path):
    p = tmp_path / "gros.iso"
    data = os.urandom(1024 * 1024 * 5 + 123)
    p.write_bytes(data)
    item = vault.quarantine(str(p), "x", "YARA")
    assert item.sha256 == hashlib.sha256(data).hexdigest()
    vault.restore(item.id, confirm=True)
    assert p.read_bytes() == data


def test_corrupt_metadata_does_not_crash_listing(vault, infected):
    vault.quarantine(str(infected), "EICAR", "ClamAV")
    (vault.dir / "deadbeef.json").write_text("{ pas du json")
    assert len(vault.items()) == 1


def test_restore_into_system_folder_refused(vault, infected, tmp_path):
    item = vault.quarantine(str(infected), "EICAR", "ClamAV")
    meta = vault.dir / f"{item.id}.json"
    data = json.loads(meta.read_text())
    data["original_path"] = str(tmp_path / "Windows" / "System32" / "evil.dll")   # altered metadata
    meta.write_text(json.dumps(data))
    with pytest.raises(QuarantineError, match="système"):
        vault.restore(item.id, confirm=True)
    with pytest.raises(QuarantineError, match="absolu"):
        vault.restore(item.id, confirm=True, destination="relatif.exe")
    assert len(vault.items()) == 1
