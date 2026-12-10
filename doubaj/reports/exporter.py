"""History export: CSV (Excel-compatible UTF-8 with BOM) and PDF (reportlab).

Arabic text is shaped (arabic-reshaper) and reordered (python-bidi) before drawing,
because PDF has no text-shaping engine. The bundled DejaVu Sans font covers Latin
and Arabic glyphs.
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path

from doubaj import APP_NAME, APP_VERSION, DEVELOPER
from doubaj.core.config import app_dir
from doubaj.database.db import Database

FONT_DIR = app_dir() / "assets" / "fonts"

SECTIONS = {
    "scans": ("Analyses", ["id", "scan_type", "started_at", "finished_at", "state", "files_scanned",
                           "threats", "errors", "skipped", "duration"]),
    "threats": ("Menaces", ["id", "detected_at", "path", "name", "category", "severity", "engine",
                            "confirmed", "verdict", "status", "source"]),
    "actions": ("Actions", ["at", "action", "target", "detail", "user_confirmed"]),
    "updates": ("Mises à jour", ["at", "component", "success", "version", "message"]),
    "errors": ("Erreurs", ["at", "source", "message"]),
}


def _rows(db: Database, section: str) -> list[dict]:
    return {"scans": db.scans, "threats": db.threats, "actions": db.actions,
            "updates": db.updates, "errors": db.errors}[section]()


def export_csv(db: Database, out_dir: Path) -> list[Path]:
    """One CSV per section. Cells starting with = + - @ are prefixed to avoid formula injection."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for key, (_, cols) in SECTIONS.items():
        p = out_dir / f"doubaj_{key}.csv"
        with open(p, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(cols)
            for r in _rows(db, key):
                row = []
                for c in cols:
                    v = "" if r.get(c) is None else str(r.get(c))
                    if v[:1] in ("=", "+", "-", "@") and not v.lstrip("-").replace(".", "").isdigit():
                        v = "'" + v
                    row.append(v)
                w.writerow(row)
        written.append(p)
    return written


def shape(text: str) -> str:
    """Prepare mixed Arabic/Latin text for PDF drawing."""
    if not any("؀" <= ch <= "ۿ" for ch in text):
        return text
    import arabic_reshaper
    from bidi.algorithm import get_display
    return get_display(arabic_reshaper.reshape(text))


def export_pdf(db: Database, path: Path, language: str = "fr") -> Path:
    from reportlab.graphics.charts.barcharts import HorizontalBarChart
    from reportlab.graphics.shapes import Drawing
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    pdfmetrics.registerFont(TTFont("DejaVu", str(FONT_DIR / "DejaVuSans.ttf")))
    pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(FONT_DIR / "DejaVuSans-Bold.ttf")))
    ar = language == "ar"
    align = 2 if ar else 0
    h1 = ParagraphStyle("h1", fontName="DejaVu-Bold", fontSize=18, alignment=align, spaceAfter=6,
                        textColor=colors.HexColor("#0B3D91"))
    h2 = ParagraphStyle("h2", fontName="DejaVu-Bold", fontSize=13, alignment=align, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("b", fontName="DejaVu", fontSize=9, alignment=align)
    cell = ParagraphStyle("c", fontName="DejaVu", fontSize=7, leading=8.5)

    T = {
        "title": ("تقرير الحماية" if ar else "Rapport de protection"),
        "generated": ("تاريخ الإنشاء" if ar else "Généré le"),
        "summary": ("ملخص" if ar else "Résumé"),
        "files": ("الملفات المفحوصة" if ar else "Fichiers analysés"),
        "threats": ("التهديدات المكتشفة" if ar else "Menaces détectées"),
        "quar": ("الملفات المعزولة" if ar else "Fichiers en quarantaine"),
        "lastupd": ("آخر تحديث لقاعدة ClamAV" if ar else "Dernière mise à jour ClamAV"),
        "bycat": ("التهديدات حسب النوع" if ar else "Menaces par catégorie"),
        "none": ("لا يوجد" if ar else "Aucun élément"),
        "never": ("أبداً" if ar else "jamais"),
    }
    P = lambda t, s=body: Paragraph(shape(str(t)).replace("&", "&amp;").replace("<", "&lt;"), s)

    doc = SimpleDocTemplate(str(path), pagesize=landscape(A4), leftMargin=1.5 * cm, rightMargin=1.5 * cm,
                            topMargin=1.2 * cm, bottomMargin=1.2 * cm,
                            title=f"{APP_NAME} - {T['title']}", author=DEVELOPER)
    st = db.stats()
    story = [P(f"{APP_NAME} — {T['title']}", h1),
             P(f"{T['generated']}: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC — v{APP_VERSION}"),
             P(T["summary"], h2)]
    summary = [[P(T["files"]), P(st["files_scanned"])], [P(T["threats"]), P(st["threats"])],
               [P(T["quar"]), P(st["quarantined"])],
               [P(T["lastupd"]), P(st["last_clamav_update"] or T["never"])]]
    t = Table(summary, colWidths=[7 * cm, 6 * cm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                           ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8EEF8"))]))
    story.append(t)

    cats = db.threat_counts_by_category()
    if cats:
        story.append(P(T["bycat"], h2))
        d = Drawing(500, 22 * len(cats) + 30)
        ch = HorizontalBarChart()
        ch.x, ch.y, ch.width, ch.height = 120, 10, 360, 22 * len(cats)
        ch.data = [list(cats.values())]
        ch.categoryAxis.categoryNames = list(cats.keys())
        ch.categoryAxis.labels.fontName = "DejaVu"
        ch.valueAxis.valueMin = 0
        ch.valueAxis.valueStep = max(1, max(cats.values()) // 5)
        ch.valueAxis.labels.fontName = "DejaVu"
        ch.bars[0].fillColor = colors.HexColor("#C0392B")
        d.add(ch)
        story.append(d)

    ar_titles = {"scans": "عمليات الفحص", "threats": "التهديدات", "actions": "الإجراءات",
                 "updates": "التحديثات", "errors": "الأخطاء"}
    for key, (title, cols) in SECTIONS.items():
        if ar:
            title = ar_titles[key]
        rows = _rows(db, key)
        story.append(P(f"{title} ({len(rows)})", h2))
        if not rows:
            story.append(P(T["none"]))
            continue
        data = [[P(c, cell) for c in cols]] + [[P("" if r.get(c) is None else r.get(c), cell) for c in cols]
                                               for r in rows[:2000]]
        tb = Table(data, repeatRows=1)
        tb.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B3D91")),
                                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(tb)
        story.append(Spacer(1, 6))
    doc.build(story)
    return path
