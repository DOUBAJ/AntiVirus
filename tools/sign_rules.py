"""Publisher tool: create a signed YARA rule package.

    python tools/sign_rules.py genkey  private.key            (once; keep it secret, offline)
    python tools/sign_rules.py sign    private.key RULES_DIR OUT_DIR VERSION

Upload everything in OUT_DIR to the HTTPS update URL. Put the printed public key in
doubaj/updater/yara_rules.py PINNED_PUBLIC_KEYS before building the EXE.
"""
from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def genkey(path: Path) -> str:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return public_b64(key)


def public_b64(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def load(path: Path) -> Ed25519PrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def sign_package(key: Ed25519PrivateKey, rules_dir: Path, out: Path, version: int) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    files = []
    for f in sorted(rules_dir.iterdir()):
        if f.suffix.lower() in (".yar", ".yara") and f.is_file():
            body = f.read_bytes()
            shutil.copyfile(f, out / f.name)
            files.append({"name": f.name, "sha256": hashlib.sha256(body).hexdigest(), "size": len(body)})
    manifest = json.dumps({"version": version,
                           "published": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                           "files": files}, indent=2).encode()
    (out / "manifest.json").write_bytes(manifest)
    (out / "manifest.json.sig").write_bytes(base64.b64encode(key.sign(manifest)))
    return out


if __name__ == "__main__":
    if sys.argv[1] == "genkey":
        print("Clé publique:", genkey(Path(sys.argv[2])))
    elif sys.argv[1] == "sign":
        k = load(Path(sys.argv[2]))
        sign_package(k, Path(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5]))
        print("Paquet signé. Clé publique:", public_b64(k))
