"""Pengecekan komponen rentan (CVE lokal) dan hardening autentikasi dasar.

- ``vulnerable_component``: mencocokkan fingerprint teknologi terhadap basis
  data CVE lokal (``data/cve_db.json``).
- ``basic_auth_hardening``: memeriksa apakah halaman login/autentikasi dasar
  membuka informasi berlebihan (mis. Basic Auth realm, header WWW-Authenticate)
  tanpa melakukan brute force.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .cve_db import scan_haystack
from .http_utils import header_list, safe_request
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register


def _data_dir() -> str:
    # data/ berada di root proyek (dua tingkat di atas app/scanner)
    return str(Path(__file__).resolve().parent.parent.parent / "data")


@register(
    "vulnerable_component",
    "Vulnerable Component (CVE)",
    "exposure",
    "Mencocokkan versi komponen yang terdeteksi dari header/HTML dengan basis data CVE lokal.",
    weight=2,
)
def vulnerable_component(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    headers = header_list(resp.headers)
    haystack = " ".join(f"{k}: {v}" for k, v in headers.items()) + "\n" + (resp.text or "")[:200_000]
    hits = scan_haystack(haystack, _data_dir())
    details: dict[str, Any] = {"matches": hits[:20], "count": len(hits)}
    for hit in hits:
        severity = hit.get("severity", "medium")
        ctx.finding(
            "outdated",
            severity,
            params={
                "component": hit.get("component"),
                "version": hit.get("detected_version"),
                "max": hit.get("max"),
                "cve": hit.get("cve"),
                "note": hit.get("note", ""),
            },
            evidence=f"{hit.get('component')} {hit.get('detected_version')} (aman: > {hit.get('max')}) — {hit.get('cve')}",
            confidence="medium",
        )
    if hits:
        return ctx.outcome("fail", 35, "check_summary.cve_found", {"count": len(hits)}, details)
    return ctx.outcome("pass", 100, "check_summary.cve_none", {}, details)


@register(
    "basic_auth_hardening",
    "Basic Auth Hardening",
    "web",
    "Memeriksa apakah endpoint menggunakan HTTP Basic Auth (WWW-Authenticate) dan apakah halaman login membuka informasi berlebihan.",
    weight=1,
)
def basic_auth_hardening(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    h = header_list(resp.headers)
    www_auth = h.get("www-authenticate", "")
    details: dict[str, Any] = {"status": resp.status_code, "www_authenticate": www_auth[:200]}
    if resp.status_code == 401 and www_auth.lower().startswith("basic"):
        details["basic_auth"] = True
        # Basic Auth tanpa HTTPS adalah temuan kritis
        if not ctx.url.startswith("https://"):
            ctx.finding("basic_over_http", "high", confidence="high")
            return ctx.outcome("fail", 20, "check_summary.basic_http", {}, details)
        # Basic Auth lewat HTTPS: informasikan sebagai temuan rendah (kredensial polos)
        ctx.finding("basic_auth", "low", confidence="medium")
        return ctx.outcome("warn", 65, "check_summary.basic_present", {}, details)
    # Periksa apakah halaman login menyingkap versi server/detail error
    body = (resp.text or "").lower()
    hints = []
    if resp.status_code == 200 and ("login" in body or "sign in" in body or "masuk" in body):
        for needle in ("fatal error", "stack trace", "sqlstate", "debug"):
            if needle in body:
                hints.append(needle)
    details["leaky_login_page"] = bool(hints)
    if hints:
        ctx.finding("leaky_login", "medium", params={"hints": ", ".join(hints)}, confidence="medium")
        return ctx.outcome("warn", 60, "check_summary.login_leaky", {"hints": ", ".join(hints)}, details)
    return ctx.outcome("pass", 100, "check_summary.no_basic_auth", {}, details)
