"""Signed YARA rule updates.

A rule package is published as two files on an HTTPS server:
    manifest.json      {"version": 7, "published": "...", "files": [{"name", "sha256", "size"}]}
    manifest.json.sig  Ed25519 signature of the exact bytes of manifest.json

The client only accepts the package if:
  * the URL is HTTPS (TLS certificate verified),
  * the signature verifies with one of the PINNED public keys (not downloaded),
  * the version is strictly newer than the installed one (no rollback),
  * every file has a safe name (*.yar / *.yara, no path), the announced size and SHA-256,
  * every file compiles with YARA.
Installation is atomic: the new rules are staged, then swapped with the old folder,
which is kept as a backup. Unknown or unsigned rules are never installed.

Publishing: tools/sign_rules.py signs a folder of rules with the private key.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import ssl
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import yara
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Public key(s) of the DOUBAJ rule publisher. The private key is NOT in the repository.
PINNED_PUBLIC_KEYS = [
    "wcYnVHktssPALgC0trpmUoUmgjEx2l+Qz47jSeeBASs=",
]

MAX_MANIFEST = 256 * 1024
MAX_RULE_FILE = 8 * 1024 * 1024
SAFE_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,100}\.(yar|yara)$")


class RuleUpdateError(Exception):
    pass


@dataclass
class RuleUpdateResult:
    success: bool
    version: int | None
    message: str
    files: list[str]


def _fetch(url: str, limit: int, context: ssl.SSLContext | None, timeout: int = 30) -> bytes:
    if not url.lower().startswith("https://"):
        raise RuleUpdateError("URL non HTTPS refusée")
    ctx = context or ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "DOUBAJ-Antivirus-Updater"})
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise RuleUpdateError(f"réponse trop volumineuse: {url}")
    return data


def _load_keys(keys: list[str]) -> list[Ed25519PublicKey]:
    out = []
    for k in keys:
        try:
            out.append(Ed25519PublicKey.from_public_bytes(base64.b64decode(k, validate=True)))
        except Exception:
            continue
    return out


def verify_manifest(manifest: bytes, signature: bytes, keys: list[str]) -> dict:
    pubs = _load_keys(keys)
    if not pubs:
        raise RuleUpdateError("aucune clé publique de confiance configurée")
    try:
        sig = base64.b64decode(signature.strip(), validate=True)
    except Exception as e:
        raise RuleUpdateError("signature illisible") from e
    for pub in pubs:
        try:
            pub.verify(sig, manifest)
            break
        except InvalidSignature:
            continue
    else:
        raise RuleUpdateError("signature invalide: mise à jour refusée")
    try:
        data = json.loads(manifest)
        version = int(data["version"])
        files = data["files"]
        assert isinstance(files, list) and files
    except Exception as e:
        raise RuleUpdateError("manifeste invalide") from e
    for f in files:
        if not SAFE_NAME.match(str(f.get("name", ""))):
            raise RuleUpdateError(f"nom de fichier refusé: {f.get('name')!r}")
        if not re.fullmatch(r"[0-9a-f]{64}", str(f.get("sha256", ""))):
            raise RuleUpdateError("SHA-256 invalide dans le manifeste")
        if not isinstance(f.get("size"), int) or not 0 < f["size"] <= MAX_RULE_FILE:
            raise RuleUpdateError("taille invalide dans le manifeste")
    data["version"] = version
    return data


class YaraRuleUpdater:
    def __init__(self, rules_dir: Path, base_url: str, *, trusted_keys: list[str] | None = None,
                 ssl_context: ssl.SSLContext | None = None):
        self.rules_dir = Path(rules_dir)
        self.base_url = base_url.rstrip("/")
        self.keys = trusted_keys if trusted_keys is not None else PINNED_PUBLIC_KEYS
        self.ctx = ssl_context

    @property
    def state_file(self) -> Path:
        return self.rules_dir / "_doubaj_rules_version.json"

    def installed_version(self) -> int:
        try:
            return int(json.loads(self.state_file.read_text())["version"])
        except (OSError, ValueError, KeyError):
            return 0

    def update(self) -> RuleUpdateResult:
        try:
            return self._update()
        except RuleUpdateError as e:
            return RuleUpdateResult(False, None, str(e), [])
        except (OSError, ssl.SSLError) as e:
            return RuleUpdateResult(False, None, f"téléchargement impossible: {e}", [])

    def _update(self) -> RuleUpdateResult:
        if not self.base_url:
            raise RuleUpdateError("aucune source de règles YARA configurée")
        manifest = _fetch(f"{self.base_url}/manifest.json", MAX_MANIFEST, self.ctx)
        sig = _fetch(f"{self.base_url}/manifest.json.sig", 1024, self.ctx)
        data = verify_manifest(manifest, sig, self.keys)
        current = self.installed_version()
        if data["version"] <= current:
            return RuleUpdateResult(True, current, f"règles YARA déjà à jour (version {current})", [])

        parent = self.rules_dir.parent
        parent.mkdir(parents=True, exist_ok=True)
        staging = parent / (self.rules_dir.name + ".staging")
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir()
        names = []
        try:
            for f in data["files"]:
                body = _fetch(f"{self.base_url}/{f['name']}", MAX_RULE_FILE, self.ctx)
                if len(body) != f["size"] or hashlib.sha256(body).hexdigest() != f["sha256"]:
                    raise RuleUpdateError(f"intégrité invalide pour {f['name']}")
                target = staging / f["name"]
                target.write_bytes(body)
                try:
                    yara.compile(filepath=str(target), includes=False,
                                 externals={"filename": "", "filepath": "", "extension": ""})
                except yara.Error as e:
                    raise RuleUpdateError(f"règle invalide {f['name']}: {e}") from e
                names.append(f["name"])
            (staging / self.state_file.name).write_text(
                json.dumps({"version": data["version"], "published": data.get("published", "")}))
            backup = parent / (self.rules_dir.name + ".previous")
            shutil.rmtree(backup, ignore_errors=True)
            if self.rules_dir.exists():
                os.replace(self.rules_dir, backup)
            os.replace(staging, self.rules_dir)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return RuleUpdateResult(True, data["version"],
                                f"règles YARA mises à jour: version {data['version']} ({len(names)} fichiers)", names)
