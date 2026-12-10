"""YARA pattern analysis.

A YARA match is NEVER treated as proof of infection: it produces Verdict.SUSPICIOUS
with confirmed=False. Only signature engines (ClamAV) produce Verdict.INFECTED.

Rules are compiled file by file, so one broken or malicious-looking rule file is
reported and skipped instead of disabling every rule.

Supported rule metadata (all optional):
    description = "..."         shown to the user
    category    = "ransomware"  one of core.models.ThreatCategory values
    severity    = "medium"      one of core.models.Severity values
    author, reference, date     shown in details
"""
from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yara

from doubaj.core.models import Detection, FileResult, Severity, ThreatCategory, Verdict

log = logging.getLogger("doubaj.yara")

RULE_EXTS = {".yar", ".yara"}
EXTERNALS = {"filename": "", "filepath": "", "extension": ""}


@dataclass
class RuleLoadReport:
    loaded: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)   # file -> error message

    @property
    def ok(self) -> bool:
        return bool(self.loaded)


@dataclass
class YaraMatchInfo:
    rule: str
    namespace: str
    description: str
    category: ThreatCategory
    severity: Severity
    meta: dict


def _enum(enum_cls, value, default):
    try:
        return enum_cls(str(value).lower())
    except ValueError:
        return default


class YaraEngine:
    name = "YARA"

    def __init__(self, rule_dirs: list[Path], *, timeout: int = 30,
                 max_file_size_mb: int = 64):
        self.rule_dirs = [Path(d) for d in rule_dirs]
        self.timeout = timeout
        self.max_bytes = max_file_size_mb * 1024 * 1024
        self._compiled: list[tuple[str, yara.Rules]] = []
        self.report = RuleLoadReport()

    # ------------------------------------------------------------- loading
    def load(self) -> RuleLoadReport:
        compiled, report = [], RuleLoadReport()
        for d in self.rule_dirs:
            if not d.is_dir():
                continue
            for f in sorted(d.rglob("*")):
                if f.suffix.lower() not in RULE_EXTS or not f.is_file():
                    continue
                ns = f.stem
                try:
                    # includes disabled: a rule file can't pull arbitrary files from disk
                    rules = yara.compile(filepath=str(f), externals=EXTERNALS, includes=False)
                except (yara.SyntaxError, yara.Error) as e:
                    report.failed[str(f)] = str(e)
                    log.warning("YARA rule file rejected %s: %s", f, e)
                    continue
                compiled.append((ns, rules))
                report.loaded.append(str(f))
        self._compiled, self.report = compiled, report
        return report

    @property
    def rule_count(self) -> int:
        return sum(len(list(r)) for _, r in self._compiled)

    # ------------------------------------------------------------- matching
    def match_file(self, path: str) -> list[YaraMatchInfo]:
        p = Path(path)
        ext = p.suffix.lower().lstrip(".")
        externals = {"filename": p.name.lower(), "filepath": str(p).lower(), "extension": ext}
        out: list[YaraMatchInfo] = []
        # libyara opens files with the ANSI API on Windows: non-ASCII paths (Arabic,
        # accents) are read by Python and passed as data instead.
        data = None
        if sys.platform == "win32" and not str(p).isascii():
            with open(p, "rb") as f:
                data = f.read(self.max_bytes + 1)
        for ns, rules in self._compiled:
            if data is not None:
                matches = rules.match(data=data, externals=externals, timeout=self.timeout)
            else:
                matches = rules.match(filepath=str(p), externals=externals, timeout=self.timeout)
            for m in matches:
                meta = dict(m.meta)
                out.append(YaraMatchInfo(
                    rule=m.rule, namespace=ns,
                    description=str(meta.get("description", "")),
                    category=_enum(ThreatCategory, meta.get("category", "suspicious"), ThreatCategory.SUSPICIOUS),
                    severity=_enum(Severity, meta.get("severity", "medium"), Severity.MEDIUM),
                    meta=meta))
        return out

    def scan_file(self, path: str) -> FileResult:
        """Detector used by ScanJob. Returns SUSPICIOUS, CLEAN, SKIPPED or ERROR."""
        try:
            size = os.path.getsize(path)
        except OSError as e:
            return FileResult(path, Verdict.ERROR, error=str(e))
        if size > self.max_bytes:
            return FileResult(path, Verdict.SKIPPED, size=size, error="YARA: fichier trop volumineux")
        try:
            matches = self.match_file(path)
        except yara.TimeoutError:
            return FileResult(path, Verdict.ERROR, size=size, error="YARA: délai dépassé")
        except (yara.Error, OSError) as e:
            return FileResult(path, Verdict.ERROR, size=size, error=f"YARA: {e}")
        if not matches:
            return FileResult(path, Verdict.CLEAN, size=size)
        dets = [Detection("YARA", f"{m.namespace}.{m.rule}", m.category, m.severity, confirmed=False)
                for m in matches]
        return FileResult(path, Verdict.SUSPICIOUS, dets, size=size)

    def as_detector(self):
        return self.scan_file
