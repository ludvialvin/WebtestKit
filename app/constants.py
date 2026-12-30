"""Konstanta tampilan (label & warna) yang dipakai di Python dan template."""

from __future__ import annotations

from typing import Any

APP_NAME = "Aegira"
APP_TAGLINE = "Security Assessment Platform"
APP_TAGLINE_KEY = "app.tagline"
APP_VERSION = "3.1.0"

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

SEVERITY_META = {
    "critical": {
        "label_key": "severity.critical",
        "color": "#ef4444",
        "badge": "bg-red-500/15 text-red-800 dark:text-red-300 border-red-500/40",
        "dot": "bg-red-500",
        "solid": "bg-red-500",
    },
    "high": {
        "label_key": "severity.high",
        "color": "#f97316",
        "badge": "bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/40",
        "dot": "bg-orange-500",
        "solid": "bg-orange-500",
    },
    "medium": {
        "label_key": "severity.medium",
        "color": "#f59e0b",
        "badge": "bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40",
        "dot": "bg-amber-400",
        "solid": "bg-amber-400",
    },
    "low": {
        "label_key": "severity.low",
        "color": "#38bdf8",
        "badge": "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/40",
        "dot": "bg-sky-400",
        "solid": "bg-sky-400",
    },
    "info": {
        "label_key": "severity.info",
        "color": "#94a3b8",
        "badge": "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/40",
        "dot": "bg-slate-400",
        "solid": "bg-slate-500",
    },
}

CHECK_STATUS_META = {
    "pass": {
        "label_key": "check_status.pass",
        "color": "#10b981",
        "badge": "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40",
        "dot": "bg-emerald-500",
    },
    "warn": {
        "label_key": "check_status.warn",
        "color": "#f59e0b",
        "badge": "bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40",
        "dot": "bg-amber-400",
    },
    "fail": {
        "label_key": "check_status.fail",
        "color": "#ef4444",
        "badge": "bg-red-500/15 text-red-800 dark:text-red-300 border-red-500/40",
        "dot": "bg-red-500",
    },
    "info": {
        "label_key": "severity.info",
        "color": "#38bdf8",
        "badge": "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/40",
        "dot": "bg-sky-400",
    },
    "error": {
        "label_key": "check_status.error",
        "color": "#a78bfa",
        "badge": "bg-violet-500/15 text-violet-600 dark:text-violet-300 border-violet-500/40",
        "dot": "bg-violet-500",
    },
}

SCAN_STATUS_META = {
    "queued": {
        "label_key": "scan_status.queued",
        "badge": "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/40",
        "color": "#94a3b8",
    },
    "running": {
        "label_key": "scan_status.running",
        "badge": "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/40",
        "color": "#22d3ee",
    },
    "done": {
        "label_key": "scan_status.done",
        "badge": "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40",
        "color": "#10b981",
    },
    "failed": {
        "label_key": "check_status.fail",
        "badge": "bg-red-500/15 text-red-800 dark:text-red-300 border-red-500/40",
        "color": "#ef4444",
    },
}

FINDING_STATUS_META = {
    "open": {
        "label_key": "finding_status.open",
        "badge": "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/40",
    },
    "confirmed": {
        "label_key": "finding_status.confirmed",
        "badge": "bg-red-500/15 text-red-800 dark:text-red-300 border-red-500/40",
    },
    "false_positive": {
        "label_key": "finding_status.false_positive",
        "badge": "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/40",
    },
    "fixed": {
        "label_key": "finding_status.fixed",
        "badge": "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40",
    },
}

CONFIDENCE_META = {
    "high": {
        "label_key": "confidence.high",
        "badge": "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    },
    "medium": {
        "label_key": "confidence.medium",
        "badge": "bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30",
    },
    "low": {
        "label_key": "confidence.low",
        "badge": "bg-slate-500/10 text-slate-700 dark:text-slate-300 border-slate-500/30",
    },
}

# Urutan kategori dipakai untuk radar chart & pengelompokan check.
CATEGORY_ORDER = ["recon", "headers", "exposure", "web", "infra", "network"]

CATEGORY_META = {
    "recon": {
        "label_key": "category.recon",
        "desc_key": "category.recon_desc",
        "color": "#22d3ee",
    },
    "headers": {
        "label_key": "category.headers",
        "desc_key": "category.headers_desc",
        "color": "#818cf8",
    },
    "exposure": {
        "label_key": "category.exposure",
        "desc_key": "category.exposure_desc",
        "color": "#f59e0b",
    },
    "web": {
        "label_key": "category.web",
        "desc_key": "category.web_desc",
        "color": "#f472b6",
    },
    "infra": {
        "label_key": "category.infra",
        "desc_key": "category.infra_desc",
        "color": "#34d399",
    },
    "network": {
        "label_key": "category.network",
        "desc_key": "category.network_desc",
        "color": "#fb7185",
    },
}

GRADE_META = {
    "A": {
        "label_key": "grade.A",
        "badge": "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40",
    },
    "B": {"label_key": "grade.B", "badge": "bg-teal-500/15 text-teal-300 border-teal-500/40"},
    "C": {"label_key": "grade.C", "badge": "bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40"},
    "D": {
        "label_key": "grade.D",
        "badge": "bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/40",
    },
    "E": {"label_key": "grade.E", "badge": "bg-red-500/15 text-red-800 dark:text-red-300 border-red-500/40"},
    "F": {"label_key": "grade.F", "badge": "bg-red-500/20 text-red-700 dark:text-red-300 border-red-500/50"},
}


def grade_for_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    if score >= 40:
        return "E"
    return "F"


# ---------------------------------------------------------------------------
# Helper pelabelan multi-bahasa
# ---------------------------------------------------------------------------
def label(meta: dict[str, Any] | None, fallback: str = "") -> str:
    """Ambil label terlokalisasi dari entri meta.

    Entri meta menyimpan ``label_key``; fungsi ini menerjemahkannya sesuai
    bahasa aktif. Bila kunci tidak ada, ``fallback`` atau nilai kunci dipakai.
    """
    if not meta:
        return fallback
    key = meta.get("label_key")
    if not key:
        return fallback or str(meta.get("label", ""))
    from .i18n import translate

    return translate(key)


def label_with(key: str, fallback: str) -> str:
    """Terjemahkan ``key``; bila belum tersedia pakai ``fallback``."""
    from .i18n import has_translation, translate

    return translate(key) if has_translation(key) else fallback


def severity_meta_localized() -> dict[str, dict[str, Any]]:
    """SEVERITY_META dengan label yang sudah diterjemahkan."""
    return {key: {**meta, "label": label(meta)} for key, meta in SEVERITY_META.items()}


def check_status_meta_localized() -> dict[str, dict[str, Any]]:
    return {key: {**meta, "label": label(meta)} for key, meta in CHECK_STATUS_META.items()}


def scan_status_meta_localized() -> dict[str, dict[str, Any]]:
    return {key: {**meta, "label": label(meta)} for key, meta in SCAN_STATUS_META.items()}


def finding_status_meta_localized() -> dict[str, dict[str, Any]]:
    return {key: {**meta, "label": label(meta)} for key, meta in FINDING_STATUS_META.items()}


def confidence_meta_localized() -> dict[str, dict[str, Any]]:
    return {key: {**meta, "label": label(meta)} for key, meta in CONFIDENCE_META.items()}


def grade_meta_localized() -> dict[str, dict[str, Any]]:
    return {key: {**meta, "label": label(meta)} for key, meta in GRADE_META.items()}


def category_meta_localized() -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for key, meta in CATEGORY_META.items():
        item = {**meta, "label": label(meta)}
        if meta.get("desc_key"):
            from .i18n import translate

            item["description"] = translate(meta["desc_key"])
        result[key] = item
    return result
