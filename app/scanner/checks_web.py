"""Pengecekan kategori web: XSS reflected, SQLi error-based, open redirect, CSRF."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, urlparse

from .http_utils import (
    extract_forms,
    get_soup,
    safe_request,
    set_query_param,
)
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register

XSS_PAYLOADS = [
    '"><script>alert(1)</script>',
    "'><img src=x onerror=alert(1)>",
    '"><svg/onload=alert(1)>',
]

SQLI_PAYLOADS = [
    "'",
    '"',
    "' OR '1'='1",
    "1' AND '1'='2",
]

SQL_ERRORS = [
    "you have an error in your sql syntax",
    "sqlstate",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlite3.operationalerror",
    "mysql_fetch",
    "ora-01756",
    "invalid input syntax for type",
    "syntax error at or near",
]

REDIRECT_PARAM_HINTS = (
    "next",
    "url",
    "redirect",
    "return",
    "returnto",
    "continue",
    "dest",
    "target",
    "to",
    "redir",
    "callback",
    "goto",
)


def _candidate_urls(html: str, base_url: str) -> list[str]:
    soup = get_soup(html, base_url)
    urls: list[str] = []
    for a in soup.find_all("a", href=True):
        href = a.get("href", "").strip()
        if href and "?" in href and not href.lower().startswith(("javascript:", "mailto:", "#")):
            from urllib.parse import urljoin

            full = urljoin(base_url, href)
            if full not in urls:
                urls.append(full)
        if len(urls) >= 12:
            break
    return urls


@register(
    "xss_reflected",
    "Uji XSS Reflected",
    "web",
    "Menyisipkan payload XSS non-destruktif pada parameter yang ditemukan dan memeriksa pantulan tanpa encoding.",
    weight=2.5,
    default_enabled=True,
)
def xss_reflected(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})

    urls = [resp.url] + _candidate_urls(resp.text, ctx.base)
    tested: list[dict[str, Any]] = []
    findings = 0
    for url in urls[:6]:
        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        if not params:
            continue
        for key, _ in params[:2]:
            for payload in XSS_PAYLOADS[:2]:
                target_url = set_query_param(url, key, payload)
                r, e = safe_request(ctx, "GET", target_url)
                tested.append({"url": target_url[:200], "param": key, "error": bool(e)})
                if e or r is None:
                    continue
                ctype = r.headers.get("Content-Type", "").lower()
                if "html" not in ctype and "xml" not in ctype:
                    continue
                if payload in r.text:
                    findings += 1
                    ctx.finding(
                        "reflected",
                        "high",
                        params={"param": key, "url": target_url},
                        evidence=f"URL: {target_url}\nPayload found verbatim in the response body ({len(r.text)} bytes)",
                        location=target_url,
                        confidence="medium",
                    )
                    break
                # pantulan parsial juga dicatat
                if "<script>alert(1)</script>" in r.text:
                    findings += 1
                    ctx.finding(
                        "partial",
                        "medium",
                        params={"param": key, "url": target_url},
                        evidence=f"URL: {target_url}",
                        location=target_url,
                        confidence="low",
                    )
                    break
    details = {"tested": tested[:30], "tested_count": len(tested), "findings": findings}
    if findings:
        return ctx.outcome("fail", 20, "check_summary.xss_found", {"count": findings}, details)
    if not tested:
        return ctx.outcome("info", None, "check_summary.no_get_params", {}, details)
    return ctx.outcome("pass", 100, "check_summary.xss_none", {"count": len(tested)}, details)


@register(
    "sqli_error_based",
    "Uji SQL Injection (Error-based)",
    "web",
    "Mengirim payload kutip pada parameter GET dan memeriksa error SQL pada respons.",
    weight=2.5,
    default_enabled=False,
)
def sqli_error_based(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})

    urls = [resp.url] + _candidate_urls(resp.text, ctx.base)
    tested: list[dict[str, Any]] = []
    findings = 0
    for url in urls[:6]:
        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        if not params:
            continue
        for key, _ in params[:2]:
            for payload in SQLI_PAYLOADS[:3]:
                target_url = set_query_param(url, key, payload)
                r, e = safe_request(ctx, "GET", target_url)
                tested.append({"url": target_url[:200], "param": key, "error": bool(e)})
                if e or r is None:
                    continue
                body_low = r.text[:60000].lower()
                matched = [sig for sig in SQL_ERRORS if sig in body_low]
                if matched:
                    findings += 1
                    ctx.finding(
                        "sqli",
                        "high",
                        params={"payload": payload, "param": key, "signals": ", ".join(matched)},
                        evidence=f"URL: {target_url}\nError signals: {', '.join(matched)}",
                        location=target_url,
                        confidence="medium",
                    )
                    break
    details = {"tested": tested[:30], "tested_count": len(tested), "findings": findings}
    if findings:
        return ctx.outcome("fail", 15, "check_summary.sqli_found", {"count": findings}, details)
    if not tested:
        return ctx.outcome("info", None, "check_summary.no_get_params", {}, details)
    return ctx.outcome("pass", 100, "check_summary.sqli_none", {"count": len(tested)}, details)


@register(
    "open_redirect",
    "Open Redirect",
    "web",
    "Menguji parameter URL yang umum dipakai untuk redirect dan memeriksa apakah server mengalihkan ke domain luar.",
    weight=1,
)
def open_redirect(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})

    urls = [resp.url] + _candidate_urls(resp.text, ctx.base)
    external = "https://aegira-redirect.invalid/"
    tested: list[dict[str, Any]] = []
    found = 0
    for url in urls[:10]:
        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        for key, _ in params:
            if key.lower() in REDIRECT_PARAM_HINTS:
                target_url = set_query_param(url, key, external)
                r, e = safe_request(ctx, "GET", target_url, allow_redirects=True)
                tested.append({"url": target_url[:200], "param": key})
                if e or r is None:
                    continue
                final = r.url
                if final.startswith("https://aegira-redirect.invalid") or "aegira-redirect.invalid" in final:
                    found += 1
                    ctx.finding(
                        "redirect",
                        "medium",
                        params={"param": key, "url": final},
                        evidence=f"GET {target_url} -> redirect to {final}",
                        location=target_url,
                        confidence="high",
                    )
    details = {"tested": tested[:20], "tested_count": len(tested), "findings": found}
    if found:
        return ctx.outcome("fail", 30, "check_summary.redirect_found", {"count": found}, details)
    if not tested:
        return ctx.outcome("info", None, "check_summary.no_redirect_params", {}, details)
    return ctx.outcome("pass", 100, "check_summary.redirect_none", {}, details)


@register(
    "csrf_protection",
    "Proteksi CSRF pada Form",
    "web",
    "Memeriksa apakah form yang mengubah state memiliki token anti-CSRF.",
    weight=1,
)
def csrf_protection(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})

    forms = extract_forms(resp.text, ctx.base)
    if not forms:
        return ctx.outcome("info", None, "check_summary.no_forms", {}, {"forms": 0})

    weak: list[dict[str, Any]] = []
    checked: list[dict[str, Any]] = []
    for form in forms:
        checked.append(
            {
                "action": form["action"][:150],
                "method": form["method"],
                "inputs": [i["name"] for i in form["inputs"]][:10],
                "has_csrf_hint": form["has_csrf_hint"],
                "has_password": form["has_password"],
            }
        )
        if form["method"] == "POST" and not form["has_csrf_hint"]:
            weak.append({"action": form["action"][:150], "has_password": form["has_password"]})

    details = {"forms": checked[:15], "weak": weak[:10], "total_forms": len(forms)}
    if weak:
        severity = "high" if any(w["has_password"] for w in weak) else "medium"
        ctx.finding(
            "weak",
            severity,
            params={"count": len(weak)},
            evidence="Forms: " + ", ".join(w["action"] for w in weak[:5]),
            confidence="low",
        )
        return ctx.outcome(
            "warn",
            55,
            "check_summary.csrf_weak",
            {"weak": len(weak), "total": len(forms)},
            details,
        )
    return ctx.outcome("pass", 100, "check_summary.csrf_ok", {}, details)
