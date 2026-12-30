"""Pemeriksaan injeksi berbasis crawler & surface (kedalaman gaya ZAP).

Menggunakan ``crawler.crawl`` untuk mengumpulkan URL berparameter dan form,
lalu menjalankan teknik injeksi non-destruktif terhadap setiap surface.
Check ini menggantikan/menambah cakupan check web lama.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from .crawler import crawl
from .injection import (
    InjectionHit,
    InjectionSurface,
    test_command_injection,
    test_crlf,
    test_lfi,
    test_sqli,
    test_ssti,
    test_xss,
)
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register


def _surfaces(ctx: CheckContext) -> list[InjectionSurface]:
    """Kumpulkan permukaan uji (query string + form) dari crawler."""
    cache = getattr(ctx, "_crawl_cache", None)
    if cache is None:
        cache = crawl(ctx)
        ctx._crawl_cache = cache  # type: ignore[attr-defined]

    surfaces: list[InjectionSurface] = []
    seen: set[tuple[str, str, str]] = set()
    for page in cache.urls:
        parsed = urlparse(page)
        for pair in parsed.query.split("&"):
            if "=" not in pair:
                continue
            name, _, value = pair.partition("=")
            key = (page, name, "query")
            if name and key not in seen:
                seen.add(key)
                surfaces.append(
                    InjectionSurface(url=page, method="GET", param=name, location="query", base_value=value or "1")
                )
    for form in cache.forms:
        action = form.get("action") or ctx.url
        for field in form.get("inputs", []):
            name = field.get("name")
            if not name or name.lower() in ("csrf", "_token", "submit"):
                continue
            key = (action, name, "form")
            if key in seen:
                continue
            seen.add(key)
            values = {f.get("name", ""): (f.get("value") or "") for f in form.get("inputs", []) if f.get("name")}
            values.pop("csrf", None)
            surfaces.append(
                InjectionSurface(
                    url=action,
                    method=form.get("method", "POST"),
                    param=name,
                    location="form",
                    base_value=values.get(name) or "1",
                    form_fields=values,
                )
            )
    return surfaces[:40]


def _run_technique(ctx: CheckContext, surfaces: list[InjectionSurface], func, limit: int = 8):
    hits: list[InjectionHit] = []
    for surface in surfaces[:limit]:
        try:
            hits.extend(func(ctx, surface))
        except Exception:
            continue
        if hits:
            break
    return hits


@register(
    "injection_xss_deep",
    "Deep Reflected XSS",
    "web",
    "XSS kontekstual pada seluruh parameter yang ditemukan crawler dengan verifikasi pantulan yang tidak di-encode.",
    weight=2.5,
)
def injection_xss_deep(ctx: CheckContext) -> CheckOutcome:
    if not ctx.config.get("active_injection", True):
        return ctx.outcome("info", None, "check_summary.skipped_limit", {"reason": "injection disabled"}, {})
    surfaces = _surfaces(ctx)
    if not surfaces:
        return ctx.outcome("info", None, "check_summary.no_get_params", {}, {"surfaces": 0})
    hits = _run_technique(ctx, surfaces, test_xss)
    details: dict[str, Any] = {"surfaces": len(surfaces), "hits": len(hits)}
    for hit in hits:
        ctx.finding(
            "reflected",
            hit.severity,
            params=hit.params,
            evidence=hit.evidence,
            location=hit.url,
            confidence=hit.confidence,
        )
    if hits:
        return ctx.outcome("fail", 15, "check_summary.xss_found", {"count": len(hits)}, details)
    return ctx.outcome("pass", 100, "check_summary.xss_none", {"count": len(surfaces)}, details)


@register(
    "injection_sqli_deep",
    "Deep SQL Injection",
    "web",
    "SQLi error-based, boolean-based, dan time-based (opsional) pada parameter dari crawler.",
    weight=2.5,
)
def injection_sqli_deep(ctx: CheckContext) -> CheckOutcome:
    if not ctx.config.get("active_injection", True):
        return ctx.outcome("info", None, "check_summary.skipped_limit", {"reason": "injection disabled"}, {})
    surfaces = _surfaces(ctx)
    if not surfaces:
        return ctx.outcome("info", None, "check_summary.no_get_params", {}, {"surfaces": 0})
    hits = _run_technique(ctx, surfaces, test_sqli)
    details = {"surfaces": len(surfaces), "hits": len(hits)}
    for hit in hits:
        variant = (
            "sqli" if hit.technique == "sqli_error" else ("boolean" if hit.technique == "sqli_boolean" else "time")
        )
        ctx.finding(
            variant,
            hit.severity,
            params=hit.params,
            evidence=hit.evidence,
            location=hit.url,
            confidence=hit.confidence,
        )
    if hits:
        return ctx.outcome("fail", 15, "check_summary.sqli_found", {"count": len(hits)}, details)
    return ctx.outcome("pass", 100, "check_summary.sqli_none", {"count": len(surfaces)}, details)


@register(
    "injection_ssti",
    "Server-Side Template Injection",
    "web",
    "Menguji evaluasi ekspresi template (SSTI) pada parameter yang terefleksi.",
    weight=2,
)
def injection_ssti(ctx: CheckContext) -> CheckOutcome:
    if not ctx.config.get("active_injection", True):
        return ctx.outcome("info", None, "check_summary.skipped_limit", {"reason": "injection disabled"}, {})
    surfaces = _surfaces(ctx)
    if not surfaces:
        return ctx.outcome("info", None, "check_summary.no_get_params", {}, {"surfaces": 0})
    hits = _run_technique(ctx, surfaces, test_ssti)
    for hit in hits:
        ctx.finding(
            "ssti", hit.severity, params=hit.params, evidence=hit.evidence, location=hit.url, confidence=hit.confidence
        )
    details = {"surfaces": len(surfaces), "hits": len(hits)}
    if hits:
        return ctx.outcome("fail", 10, "check_summary.ssti_found", {"count": len(hits)}, details)
    return ctx.outcome("pass", 100, "check_summary.ssti_none", {"count": len(surfaces)}, details)


@register(
    "injection_command",
    "Command Injection",
    "web",
    "Menguji injeksi perintah (echo/time-based non-destruktif) pada parameter numerik.",
    weight=2,
)
def injection_command(ctx: CheckContext) -> CheckOutcome:
    if not ctx.config.get("active_injection", True):
        return ctx.outcome("info", None, "check_summary.skipped_limit", {"reason": "injection disabled"}, {})
    surfaces = _surfaces(ctx)
    if not surfaces:
        return ctx.outcome("info", None, "check_summary.no_get_params", {}, {"surfaces": 0})
    hits = _run_technique(ctx, surfaces, test_command_injection)
    for hit in hits:
        ctx.finding(
            "cmdi", hit.severity, params=hit.params, evidence=hit.evidence, location=hit.url, confidence=hit.confidence
        )
    details = {"surfaces": len(surfaces), "hits": len(hits)}
    if hits:
        return ctx.outcome("fail", 8, "check_summary.cmdi_found", {"count": len(hits)}, details)
    return ctx.outcome("pass", 100, "check_summary.cmdi_none", {"count": len(surfaces)}, details)


@register(
    "injection_lfi",
    "Path Traversal / LFI",
    "web",
    "Menguji traversal path untuk membaca file lokal (pola isi, non-destruktif).",
    weight=2,
)
def injection_lfi(ctx: CheckContext) -> CheckOutcome:
    if not ctx.config.get("active_injection", True):
        return ctx.outcome("info", None, "check_summary.skipped_limit", {"reason": "injection disabled"}, {})
    surfaces = [s for s in _surfaces(ctx) if re.search(r"file|path|page|template|doc|dir|download", s.param, re.I)]
    if not surfaces:
        return ctx.outcome("info", None, "check_summary.no_get_params", {}, {"surfaces": 0})
    hits = _run_technique(ctx, surfaces, test_lfi)
    for hit in hits:
        ctx.finding(
            "lfi", hit.severity, params=hit.params, evidence=hit.evidence, location=hit.url, confidence=hit.confidence
        )
    details = {"surfaces": len(surfaces), "hits": len(hits)}
    if hits:
        return ctx.outcome("fail", 8, "check_summary.lfi_found", {"count": len(hits)}, details)
    return ctx.outcome("pass", 100, "check_summary.lfi_none", {"count": len(surfaces)}, details)


@register(
    "injection_crlf",
    "CRLF / Header Injection",
    "web",
    "Menguji injeksi header via parameter (response splitting).",
    weight=1,
)
def injection_crlf(ctx: CheckContext) -> CheckOutcome:
    if not ctx.config.get("active_injection", True):
        return ctx.outcome("info", None, "check_summary.skipped_limit", {"reason": "injection disabled"}, {})
    surfaces = _surfaces(ctx)
    if not surfaces:
        return ctx.outcome("info", None, "check_summary.no_get_params", {}, {"surfaces": 0})
    hits = _run_technique(ctx, surfaces, test_crlf)
    for hit in hits:
        ctx.finding(
            "crlf", hit.severity, params=hit.params, evidence=hit.evidence, location=hit.url, confidence=hit.confidence
        )
    details = {"surfaces": len(surfaces), "hits": len(hits)}
    if hits:
        return ctx.outcome("fail", 40, "check_summary.crlf_found", {"count": len(hits)}, details)
    return ctx.outcome("pass", 100, "check_summary.crlf_none", {"count": len(surfaces)}, details)
