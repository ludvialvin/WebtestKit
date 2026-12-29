"""Generator laporan PDF dari hasil scan (ReportLab).

Menghasilkan dokumen A4 dengan kop, ringkasan skor, tabel temuan per tingkat
keparahan, hasil pemeriksaan, dan detail tiap temuan beserta bukti.

Font DejaVu dipakai bila tersedia agar karakter Unicode (mis. em dash dan
tanda baca Indonesia) tampil benar; jika tidak, jatuh ke font bawaan Helvetica.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from .constants import CATEGORY_META, GRADE_META, SEVERITY_META, SEVERITY_ORDER
from .constants import label as _label
from .i18n import translate as _t

APP_TITLE = "Aegira"

# Palet warna
INK = colors.HexColor("#0f172a")
MUTED = colors.HexColor("#64748b")
LINE = colors.HexColor("#cbd5e1")
HEAD_BG = colors.HexColor("#0f172a")
SOFT_BG = colors.HexColor("#f1f5f9")

SEVERITY_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#0284c7"),
    "info": colors.HexColor("#64748b"),
}

CHECK_STATUS_COLORS = {
    "pass": colors.HexColor("#059669"),
    "warn": colors.HexColor("#d97706"),
    "fail": colors.HexColor("#dc2626"),
    "info": colors.HexColor("#0284c7"),
    "error": colors.HexColor("#7c3aed"),
}

CHECK_STATUS_LABELS = {
    "pass": "Lulus",
    "warn": "Peringatan",
    "fail": "Gagal",
    "info": "Info",
    "error": "Error",
}

FONT_CANDIDATES = [
    (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ),
    (
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    ),
    ("/Library/Fonts/Arial Unicode.ttf", "/Library/Fonts/Arial Unicode.ttf", "/Library/Fonts/Courier New.ttf"),
]

_REGISTERED: dict[str, str] | None = None


def _register_fonts() -> dict[str, str]:
    """Daftarkan font Unicode sekali saja; kembalikan nama font yang dipakai."""
    global _REGISTERED
    if _REGISTERED is not None:
        return _REGISTERED

    candidates = list(FONT_CANDIDATES)
    # Font yang di-vendor bersama aplikasi (opsional)
    vendor = Path(__file__).resolve().parent / "static" / "fonts"
    candidates.insert(
        0, (str(vendor / "DejaVuSans.ttf"), str(vendor / "DejaVuSans-Bold.ttf"), str(vendor / "DejaVuSansMono.ttf"))
    )

    for regular, bold, mono in candidates:
        try:
            if not (Path(regular).exists() and Path(bold).exists()):
                continue
            pdfmetrics.registerFont(TTFont("Aegira", regular))
            pdfmetrics.registerFont(TTFont("Aegira-Bold", bold))
            mono_path = mono if Path(mono).exists() else regular
            pdfmetrics.registerFont(TTFont("Aegira-Mono", mono_path))
            pdfmetrics.registerFontFamily(
                "Aegira", normal="Aegira", bold="Aegira-Bold", italic="Aegira", boldItalic="Aegira-Bold"
            )
            _REGISTERED = {"body": "Aegira", "bold": "Aegira-Bold", "mono": "Aegira-Mono"}
            return _REGISTERED
        except Exception:
            continue

    _REGISTERED = {"body": "Helvetica", "bold": "Helvetica-Bold", "mono": "Courier"}
    return _REGISTERED


def _escape(text: Any) -> str:
    """Escape karakter khusus untuk Paragraph ReportLab."""
    return str(text if text is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _clip(text: Any, limit: int) -> str:
    value = str(text if text is not None else "")
    if len(value) <= limit:
        return value
    return value[:limit] + f"\n… (dipotong, total {len(value)} karakter)"


def build_styles() -> dict[str, ParagraphStyle]:
    fonts = _register_fonts()
    base = getSampleStyleSheet()
    styles: dict[str, ParagraphStyle] = {}
    styles["title"] = ParagraphStyle(
        "PKTitle",
        parent=base["Title"],
        fontName=fonts["bold"],
        fontSize=19,
        leading=23,
        textColor=colors.white,
        alignment=TA_LEFT,
        spaceAfter=2,
    )
    styles["subtitle"] = ParagraphStyle(
        "PKSubtitle",
        parent=base["Normal"],
        fontName=fonts["body"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#cbd5e1"),
    )
    styles["h1"] = ParagraphStyle(
        "PKH1",
        parent=base["Heading1"],
        fontName=fonts["bold"],
        fontSize=13,
        leading=17,
        textColor=INK,
        spaceBefore=12,
        spaceAfter=6,
    )
    styles["h2"] = ParagraphStyle(
        "PKH2",
        parent=base["Heading2"],
        fontName=fonts["bold"],
        fontSize=10.5,
        leading=14,
        textColor=INK,
        spaceBefore=8,
        spaceAfter=4,
    )
    styles["body"] = ParagraphStyle(
        "PKBody",
        parent=base["BodyText"],
        fontName=fonts["body"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1e293b"),
        alignment=TA_JUSTIFY,
    )
    styles["small"] = ParagraphStyle(
        "PKSmall",
        parent=basis_small(fonts),
        fontSize=8,
        leading=11,
        textColor=MUTED,
    )
    styles["label"] = ParagraphStyle(
        "PKLabel",
        parent=base["Normal"],
        fontName=fonts["bold"],
        fontSize=8,
        leading=11,
        textColor=MUTED,
    )
    styles["value"] = ParagraphStyle(
        "PKValue",
        parent=base["Normal"],
        fontName=fonts["body"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#1e293b"),
    )
    styles["mono"] = ParagraphStyle(
        "PKMono",
        parent=base["Code"],
        fontName=fonts["mono"],
        fontSize=7.2,
        leading=9.6,
        textColor=colors.HexColor("#334155"),
    )
    styles["cell"] = ParagraphStyle(
        "PKCell",
        parent=base["Normal"],
        fontName=fonts["body"],
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor("#1e293b"),
    )
    styles["cellbold"] = ParagraphStyle(
        "PKCellBold",
        parent=base["Normal"],
        fontName=fonts["bold"],
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor("#1e293b"),
    )
    styles["cellhead"] = ParagraphStyle(
        "PKCellHead",
        parent=base["Normal"],
        fontName=fonts["bold"],
        fontSize=8,
        leading=10.5,
        textColor=colors.white,
    )
    return styles


def basis_small(fonts: dict[str, str]):
    base = getSampleStyleSheet()
    style = base["Normal"]
    style.fontName = fonts["body"]
    return style


def _header_footer(canvas, doc, site_name: str, scan_id: Any, generated: str) -> None:
    """Gambar kop tipis dan nomor halaman pada setiap halaman."""
    canvas.saveState()
    width, height = A4
    fonts = _register_fonts()
    # garis atas
    canvas.setStrokeColor(LINE)
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, height - 14 * mm, width - 18 * mm, height - 14 * mm)
    canvas.setFont(fonts["body"], 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, height - 12 * mm, f"{APP_TITLE} — {_t('report.security_title')}")
    canvas.drawRightString(width - 18 * mm, height - 12 * mm, f"Scan #{scan_id} · {_escape(site_name)[:60]}")
    # footer
    canvas.line(18 * mm, 15 * mm, width - 18 * mm, 15 * mm)
    canvas.setFont(fonts["body"], 7.5)
    canvas.drawString(18 * mm, 11 * mm, f"{_t('report.generated')}: {generated}")
    canvas.drawRightString(width - 18 * mm, 11 * mm, f"{doc.page}")
    canvas.restoreState()


def _info_table(rows: list[tuple[str, str]], styles: dict[str, ParagraphStyle]) -> Table:
    data = [[Paragraph(_escape(k), styles["label"]), Paragraph(_escape(v), styles["value"])] for k, v in rows]
    table = Table(data, colWidths=[38 * mm, 135 * mm])
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("LINEBELOW", (0, 0), (-1, -2), 0.25, colors.HexColor("#e2e8f0")),
            ]
        )
    )
    return table


def _severity_summary(scan: dict[str, Any], styles: dict[str, ParagraphStyle]) -> Table:
    head = [Paragraph("Tingkat", styles["cellhead"])]
    counts = [Paragraph("Jumlah", styles["cellhead"])]
    for sev in SEVERITY_ORDER:
        meta = SEVERITY_META[sev]
        head.append(Paragraph(f'<font color="#ffffff">{_escape(_label(meta))}</font>', styles["cellhead"]))
        counts.append(Paragraph(str(scan.get(f"{sev}_count", 0)), styles["cellbold"]))

    table = Table([head, counts], colWidths=[26 * mm] + [18 * mm] * len(SEVERITY_ORDER))
    style = [
        ("BACKGROUND", (0, 0), (0, 1), HEAD_BG),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.white),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for idx, sev in enumerate(SEVERITY_ORDER, start=1):
        style.append(("BACKGROUND", (idx, 0), (idx, 0), SEVERITY_COLORS[sev]))
        style.append(("BACKGROUND", (idx, 1), (idx, 1), SOFT_BG))
    table.setStyle(TableStyle(style))
    return table


def _checks_table(checks: list[dict[str, Any]], styles: dict[str, ParagraphStyle]) -> Table:
    head = [
        Paragraph(col, styles["cellhead"])
        for col in (
            _t("report.check"),
            _t("report.category"),
            _t("common.status"),
            _t("common.score"),
            _t("report.summary_col"),
        )
    ]
    rows = [head]
    for c in checks:
        status = c.get("status", "info")
        category = CATEGORY_META.get(c.get("category"), {}).get("label", c.get("category") or "-")
        score = c.get("score")
        rows.append(
            [
                Paragraph(_escape(c.get("name") or "-"), styles["cellbold"]),
                Paragraph(_escape(category), styles["cell"]),
                Paragraph(
                    f'<font color="{CHECK_STATUS_COLORS.get(status, MUTED).hexval().replace("0x", "#")}"><b>{_escape(CHECK_STATUS_LABELS.get(status, status))}</b></font>',
                    styles["cell"],
                ),
                Paragraph(
                    "—" if score is None else f"{score:.0f}" if isinstance(score, float) else str(score), styles["cell"]
                ),
                Paragraph(_escape(c.get("summary") or "-"), styles["cell"]),
            ]
        )
    table = Table(rows, colWidths=[42 * mm, 24 * mm, 20 * mm, 12 * mm, 75 * mm], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.3, LINE),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("ALIGN", (3, 1), (3, -1), "CENTER"),
            ]
        )
    )
    return table


def _finding_block(idx: int, finding: dict[str, Any], styles: dict[str, ParagraphStyle]) -> list[Any]:
    severity = finding.get("severity", "info")
    meta = SEVERITY_META.get(severity, SEVERITY_META["info"])
    color = SEVERITY_COLORS.get(severity, MUTED)
    category = _label(CATEGORY_META.get(finding.get("category"), {}), finding.get("category") or "-")

    badge = Table(
        [
            [
                Paragraph(
                    f'<font color="#ffffff"><b>{idx}. {_escape(finding.get("title") or "-")}</b></font>',
                    ParagraphStyle(
                        "PKFB",
                        parent=styles["h2"],
                        textColor=colors.white,
                        fontSize=10,
                        leading=13,
                        spaceBefore=0,
                        spaceAfter=0,
                    ),
                ),
                Paragraph(
                    f'<font color="#ffffff">{_escape(_label(meta)).upper()}</font>',
                    ParagraphStyle("PKFS", parent=styles["small"], textColor=colors.white, fontSize=7.5, alignment=2),
                ),
            ]
        ],
        colWidths=[141 * mm, 32 * mm],
    )
    badge.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), HEAD_BG),
                ("BACKGROUND", (1, 0), (1, 0), color),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )

    flow: list[Any] = [badge, Spacer(1, 4)]
    flow.append(
        _info_table(
            [
                (_t("report.category"), category),
                (_t("report.check"), str(finding.get("check_id") or "-")),
                (_t("report.confidence"), str(finding.get("confidence") or "-")),
                (_t("common.status"), str(finding.get("status") or "-")),
                (_t("report.location"), str(finding.get("location") or "-")),
            ],
            styles,
        )
    )
    flow.append(Spacer(1, 5))

    if finding.get("description"):
        flow.append(Paragraph(_t("report.description"), styles["h2"]))
        flow.append(Paragraph(_escape(_clip(finding["description"], 3000)).replace("\n", "<br/>"), styles["body"]))

    if finding.get("evidence"):
        flow.append(Paragraph(_t("report.evidence"), styles["h2"]))
        evidence = Table(
            [
                [
                    Paragraph(
                        _escape(_clip(finding["evidence"], 2500)).replace("\n", "<br/>").replace(" ", "&nbsp;"),
                        styles["mono"],
                    )
                ]
            ],
            colWidths=[173 * mm],
        )
        evidence.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), SOFT_BG),
                    ("BOX", (0, 0), (-1, -1), 0.3, LINE),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        flow.append(evidence)

    if finding.get("recommendation"):
        flow.append(Paragraph(_t("report.recommendation"), styles["h2"]))
        flow.append(
            Paragraph(
                f'<font color="#047857">{_escape(_clip(finding["recommendation"], 1500)).replace(chr(10), "<br/>")}</font>',
                styles["body"],
            )
        )

    flow.append(Spacer(1, 10))
    return flow


def scan_report_pdf(scan: dict[str, Any], generated_at: str | None = None) -> bytes:
    """Bangun laporan PDF dan kembalikan sebagai bytes."""
    from datetime import datetime, timezone

    styles = build_styles()
    site = scan.get("website") or {}
    findings = scan.get("findings") or []
    checks = scan.get("checks") or []
    generated = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    buffer = io.BytesIO()
    doc = BaseDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        title=f"Laporan Pentest — {site.get('name', 'scan')} #{scan.get('id')}",
        author=APP_TITLE,
        subject="Laporan pemindaian keamanan web",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates(
        [
            PageTemplate(
                id="all",
                frames=[frame],
                onPage=lambda canvas, d: _header_footer(
                    canvas, d, str(site.get("name") or "-"), scan.get("id"), generated
                ),
            )
        ]
    )

    story: list[Any] = []

    # Kop judul
    title_block = Table(
        [
            [Paragraph(_t("report.security_title"), styles["title"])],
            [
                Paragraph(
                    f"{_escape(site.get('name') or '-')} · {_escape(site.get('url') or '-')}",
                    styles["subtitle"],
                )
            ],
        ],
        colWidths=[173 * mm],
    )
    title_block.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), HEAD_BG),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (0, 0), 12),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 12),
                ("TOPPADDING", (0, 1), (0, 1), 0),
            ]
        )
    )
    story.append(title_block)
    story.append(Spacer(1, 12))

    # Skor + ringkasan
    grade = scan.get("grade") or "-"
    grade_label = GRADE_META.get(grade, {}).get("label", "-")
    score_value = scan.get("score")
    score_text = (
        "—" if score_value is None else (f"{score_value:.1f}" if isinstance(score_value, float) else str(score_value))
    )

    score_card = Table(
        [
            [
                Paragraph(_t("common.score").upper(), styles["cellhead"]),
                Paragraph(_t("common.grade").upper(), styles["cellhead"]),
                Paragraph(_t("common.findings").upper(), styles["cellhead"]),
                Paragraph(_t("common.checks").upper(), styles["cellhead"]),
            ],
            [
                Paragraph(f'<font size="20" color="#0f172a"><b>{score_text}</b></font>', styles["cell"]),
                Paragraph(
                    f'<font size="20" color="#0f172a"><b>{_escape(grade)}</b></font> <font size="8" color="#64748b">{_escape(grade_label)}</font>',
                    styles["cell"],
                ),
                Paragraph(f'<font size="20" color="#0f172a"><b>{len(findings)}</b></font>', styles["cell"]),
                Paragraph(
                    f'<font size="20" color="#0f172a"><b>{scan.get("checks_done", len(checks))}</b></font> <font size="8" color="#64748b">/ {scan.get("checks_total", len(checks))}</font>',
                    styles["cell"],
                ),
            ],
        ],
        colWidths=[45 * mm, 46 * mm, 35 * mm, 47 * mm],
    )
    score_card.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
                ("BACKGROUND", (0, 1), (-1, 1), SOFT_BG),
                ("BOX", (0, 0), (-1, -1), 0.4, LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.white),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(score_card)
    story.append(Spacer(1, 12))

    # Informasi scan
    story.append(Paragraph(_t("report.scan_info"), styles["h1"]))
    story.append(
        _info_table(
            [
                (_t("report.target_name"), str(site.get("name") or "-")),
                ("URL", str(site.get("url") or "-")),
                ("Host", str(site.get("host") or "-")),
                (_t("report.scan_id"), f"#{scan.get('id')}"),
                (_t("common.status"), str(scan.get("status") or "-")),
                (_t("report.started"), str(scan.get("started_at") or "-")),
                (_t("report.finished"), str(scan.get("finished_at") or "-")),
                (_t("report.generated"), generated),
            ],
            styles,
        )
    )
    if site.get("notes"):
        story.append(Spacer(1, 6))
        story.append(Paragraph("Catatan / Ruang Lingkup", styles["h2"]))
        story.append(Paragraph(_escape(site["notes"]).replace("\n", "<br/>"), styles["body"]))

    # Ringkasan temuan
    story.append(Paragraph(_t("report.summary"), styles["h1"]))
    story.append(_severity_summary(scan, styles))
    story.append(Spacer(1, 8))

    risky = sum(scan.get(f"{s}_count", 0) for s in ("critical", "high", "medium", "low"))
    if risky == 0:
        verdict = "Tidak ditemukan temuan berisiko pada pemindaian ini."
    else:
        verdict = (
            f"Terdapat <b>{risky}</b> temuan berisiko "
            f"(kritis {scan.get('critical_count', 0)}, tinggi {scan.get('high_count', 0)}, "
            f"sedang {scan.get('medium_count', 0)}, rendah {scan.get('low_count', 0)})."
        )
    story.append(Paragraph(verdict, styles["body"]))

    # Hasil pemeriksaan
    if checks:
        story.append(Paragraph(_t("report.results"), styles["h1"]))
        story.append(_checks_table(checks, styles))
        story.append(Spacer(1, 6))

        mentioned = {
            "name",
            "category",
            "status",
            "score",
            "summary",
            "duration_ms",
            "id",
            "scan_id",
            "check_id",
            "created_at",
            "details_parsed",
        }
        for c in checks:
            details = c.get("details_parsed") or {}
            interesting = {k: v for k, v in details.items() if k not in mentioned}
            if not interesting:
                continue
            payload = json.dumps(interesting, ensure_ascii=False, indent=2, default=str)
            story.append(
                KeepTogether(
                    [
                        Paragraph(_t("report.technical_detail", name=_escape(c.get("name") or "-")), styles["h2"]),
                        Table(
                            [
                                [
                                    Paragraph(
                                        _escape(_clip(payload, 1800)).replace("\n", "<br/>").replace(" ", "&nbsp;"),
                                        styles["mono"],
                                    )
                                ]
                            ],
                            colWidths=[173 * mm],
                            style=TableStyle(
                                [
                                    ("BACKGROUND", (0, 0), (-1, -1), SOFT_BG),
                                    ("BOX", (0, 0), (-1, -1), 0.3, LINE),
                                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                                ]
                            ),
                        ),
                        Spacer(1, 8),
                    ]
                )
            )

    # Detail temuan
    story.append(PageBreak())
    story.append(Paragraph(f"{_t('report.finding_details')} ({len(findings)})", styles["h1"]))
    if not findings:
        story.append(Paragraph(_t("report.no_findings_scan"), styles["body"]))
    else:
        for idx, finding in enumerate(findings, start=1):
            story.extend(_finding_block(idx, finding, styles))

    # Penutup
    story.append(Spacer(1, 8))
    story.append(
        Paragraph(
            f"<i>{_escape(_t('report.footer', app=APP_TITLE))}</i>",
            styles["small"],
        )
    )

    doc.build(story)
    return buffer.getvalue()
