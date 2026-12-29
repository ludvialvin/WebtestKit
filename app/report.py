"""Generator laporan Markdown dari hasil scan."""

from __future__ import annotations

from typing import Any

from .constants import CATEGORY_META, SEVERITY_META
from .constants import label as _label
from .i18n import translate as t


def scan_report_markdown(scan: dict[str, Any]) -> str:
    """Bangun laporan Markdown untuk satu scan (dengan checks & findings)."""
    site = scan.get("website") or {}
    lines: list[str] = []
    lines.append(f"# {t('report.title')} — {site.get('name', '-')}")
    lines.append("")
    lines.append(f"- **URL:** {site.get('url', '-')}")
    lines.append(f"- **Host:** {site.get('host', '-')}")
    lines.append(f"- **{t('report.scan_id')}:** {scan.get('id')}")
    lines.append(f"- **{t('report.started')}:** {scan.get('started_at') or '-'}")
    lines.append(f"- **{t('report.finished')}:** {scan.get('finished_at') or '-'}")
    lines.append(f"- **{t('common.status')}:** {scan.get('status')}")
    lines.append(f"- **{t('common.score')}:** {scan.get('score')} (Grade {scan.get('grade') or '-'})")
    lines.append("")
    if site.get("notes"):
        lines.append(f"## {t('report.target_notes')}")
        lines.append("")
        lines.append(site["notes"])
        lines.append("")

    findings = scan.get("findings") or []
    lines.append(f"## {t('report.summary')}")
    lines.append("")
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    lines.append(f"| {t('report.level')} | {t('report.count')} |")
    lines.append("| --- | --- |")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {_label(SEVERITY_META[sev])} | {counts.get(sev, 0)} |")
    lines.append("")

    lines.append(f"## {t('report.results')}")
    lines.append("")
    checks = scan.get("checks") or []
    for c in checks:
        cat = CATEGORY_META.get(c.get("category"), {}).get("label", c.get("category"))
        score = f"{c.get('score')}" if c.get("score") is not None else "—"
        lines.append(f"### {c.get('name')} ({cat})")
        lines.append("")
        lines.append(f"- **{t('common.status')}:** **{t('check_status.' + str(c.get('status')))}**")
        lines.append(f"- {t('common.score')}: {score}")
        lines.append(f"- {t('report.summary_col')}: {c.get('summary') or '-'}")
        lines.append("")
        details = c.get("details_parsed") or {}
        if details:
            lines.append("```json")
            import json

            lines.append(json.dumps(details, indent=2, ensure_ascii=False, default=str)[:4000])
            lines.append("```")
            lines.append("")

    lines.append(f"## {t('report.finding_details')}")
    lines.append("")
    if not findings:
        lines.append(t("report.no_findings"))
        lines.append("")
    for idx, f in enumerate(findings, start=1):
        sev = SEVERITY_META.get(f.get("severity"), {}).get("label", f.get("severity"))
        lines.append(f"### {idx}. {f.get('title')} — {sev}")
        lines.append("")
        lines.append(
            f"- **{t('report.category')}:** {t(CATEGORY_META.get(f.get('category'), {}).get('label_key', ''))}"
        )
        lines.append(f"- **{t('report.check')}:** {f.get('check_id')}")
        lines.append(f"- **{t('report.confidence')}:** {f.get('confidence')}")
        lines.append(f"- **{t('report.location')}:** {f.get('location') or '-'}")
        lines.append("")
        lines.append(f"**{t('report.description')}:**")
        lines.append("")
        lines.append(f.get("description") or "-")
        lines.append("")
        if f.get("evidence"):
            lines.append(f"**{t('report.evidence')}:**")
            lines.append("")
            lines.append("```")
            lines.append(str(f.get("evidence"))[:3000])
            lines.append("```")
            lines.append("")
        if f.get("recommendation"):
            lines.append(f"**{t('report.recommendation')}:**")
            lines.append("")
            lines.append(f["recommendation"])
            lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("_" + t("report.generated_by", app="Aegira") + "_")
    lines.append("")
    return "\n".join(lines)
