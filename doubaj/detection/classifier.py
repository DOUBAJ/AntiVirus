"""Turn an engine's threat name into a category + severity.

ClamAV names follow `Platform.Category.Name-Variant` (e.g. Win.Trojan.Agent-123,
PUA.Win.Adware.Foo, Win.Ransomware.WannaCry-1). We only read what the engine
reports; we never invent a category the name does not support.
"""
from __future__ import annotations

import re

from doubaj.core.models import Detection, Severity, ThreatCategory

_CLAMAV_KEYWORDS: list[tuple[str, ThreatCategory, Severity]] = [
    ("ransom", ThreatCategory.RANSOMWARE, Severity.CRITICAL),
    ("cryptolocker", ThreatCategory.RANSOMWARE, Severity.CRITICAL),
    ("trojan", ThreatCategory.TROJAN, Severity.HIGH),
    ("downloader", ThreatCategory.TROJAN, Severity.HIGH),
    ("dropper", ThreatCategory.TROJAN, Severity.HIGH),
    ("backdoor", ThreatCategory.TROJAN, Severity.CRITICAL),
    ("rat", ThreatCategory.TROJAN, Severity.CRITICAL),
    ("spyware", ThreatCategory.SPYWARE, Severity.HIGH),
    ("keylogger", ThreatCategory.SPYWARE, Severity.HIGH),
    ("infostealer", ThreatCategory.SPYWARE, Severity.HIGH),
    ("stealer", ThreatCategory.SPYWARE, Severity.HIGH),
    ("worm", ThreatCategory.WORM, Severity.HIGH),
    ("virus", ThreatCategory.VIRUS, Severity.HIGH),
    ("exploit", ThreatCategory.EXPLOIT, Severity.HIGH),
    ("adware", ThreatCategory.ADWARE, Severity.LOW),
    ("coinminer", ThreatCategory.PUA, Severity.MEDIUM),
    ("miner", ThreatCategory.PUA, Severity.MEDIUM),
    ("malware", ThreatCategory.MALWARE, Severity.HIGH),
    ("phishing", ThreatCategory.MALWARE, Severity.MEDIUM),
]


def _tokens(name: str) -> list[str]:
    return [t for t in re.split(r"[.\-_:/ ]+", name.lower()) if t]


def classify_clamav(name: str) -> Detection:
    lower = name.lower()
    tokens = _tokens(name)
    if "eicar" in lower or (len(tokens) > 1 and tokens[1] == "test"):
        return Detection("ClamAV", name, ThreatCategory.TEST_FILE, Severity.INFO, confirmed=True)
    if tokens and tokens[0] == "pua":
        cat = ThreatCategory.ADWARE if "adware" in tokens else ThreatCategory.PUA
        return Detection("ClamAV", name, cat, Severity.LOW, confirmed=True)
    if tokens and tokens[0] == "heuristics":
        # e.g. Heuristics.Encrypted.Zip, Heuristics.Limits.Exceeded: not a signature hit.
        return Detection("ClamAV", name, ThreatCategory.SUSPICIOUS, Severity.MEDIUM, confirmed=False)
    for kw, cat, sev in _CLAMAV_KEYWORDS:
        if kw in tokens or (len(kw) > 4 and kw in lower):
            return Detection("ClamAV", name, cat, sev, confirmed=True)
    return Detection("ClamAV", name, ThreatCategory.MALWARE, Severity.HIGH, confirmed=True)
