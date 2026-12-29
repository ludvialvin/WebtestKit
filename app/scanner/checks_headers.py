"""Pengecekan kategori headers: header keamanan, cookie, CORS, metode HTTP."""

from __future__ import annotations

from typing import Any

from .http_utils import header_list, parse_set_cookies, safe_request, security_header_map
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register

SECURITY_HEADER_RULES = [
    (
        "strict-transport-security",
        "Strict-Transport-Security",
        "high",
        100,
        "Tambahkan header Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
        "Mencegah downgrade ke HTTP dan melindungi cookie dari penyadapan.",
    ),
    (
        "content-security-policy",
        "Content-Security-Policy",
        "high",
        100,
        "Definisikan Content-Security-Policy yang ketat, misalnya default-src 'self'.",
        "Mengurangi risiko XSS dan injeksi konten.",
    ),
    (
        "x-frame-options",
        "X-Frame-Options",
        "medium",
        60,
        "Tambahkan X-Frame-Options: DENY atau SAMEORIGIN (atau frame-ancestors pada CSP).",
        "Melindungi dari clickjacking.",
    ),
    (
        "x-content-type-options",
        "X-Content-Type-Options",
        "low",
        45,
        "Tambahkan header X-Content-Type-Options: nosniff.",
        "Mencegah MIME sniffing.",
    ),
    (
        "referrer-policy",
        "Referrer-Policy",
        "low",
        40,
        "Tambahkan Referrer-Policy: strict-origin-when-cross-origin atau no-referrer.",
        "Mengurangi kebocoran URL ke pihak ketiga.",
    ),
    (
        "permissions-policy",
        "Permissions-Policy",
        "low",
        30,
        "Tambahkan Permissions-Policy untuk membatasi fitur browser yang tidak dibutuhkan.",
        "Mengurangi permukaan serangan fitur browser.",
    ),
]


@register(
    "security_headers",
    "Header Keamanan HTTP",
    "headers",
    "Memeriksa keberadaan header keamanan penting: HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy.",
    weight=3,
)
def security_headers(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})

    present = security_header_map(resp.headers)
    total = sum(rule[3] for rule in SECURITY_HEADER_RULES)
    earned = 0.0
    per_header: dict[str, Any] = {}
    missing: list[str] = []

    for key, label, severity, weight, recommendation, why in SECURITY_HEADER_RULES:
        value = present.get(key, "")
        ok = bool(value)
        can = True
        if key == "strict-transport-security" and resp.url.startswith("http://"):
            can = False
        per_header[key] = {"present": ok, "value": value[:400] if value else ""}
        if ok:
            earned += weight
        else:
            missing.append(label)
            if can:
                ctx.finding(
                    "missing",
                    severity,
                    params={"header": label, "url": resp.url, "why": why},
                    evidence=f"Response header does not include '{label}'",
                    confidence="high",
                    title_fallback=f"{label} header is missing",
                    description_fallback=f"The response from {resp.url} does not include the {label} header. {why}",
                    recommendation_fallback=recommendation,
                )
    details = {
        "url": resp.url,
        "headers": per_header,
        "missing": missing,
        "present_count": sum(1 for v in per_header.values() if v["present"]),
    }
    score = round(earned / total * 100)
    status = "pass" if score >= 85 else ("warn" if score >= 50 else "fail")
    if missing:
        return ctx.outcome(
            status,
            score,
            "check_summary.headers_missing",
            {"names": ", ".join(missing[:5])},
            details,
        )
    return ctx.outcome(status, score, "check_summary.headers_all", {}, details)


@register(
    "cookie_security",
    "Atribut Keamanan Cookie",
    "headers",
    "Memeriksa atribut Secure, HttpOnly, dan SameSite pada cookie yang diset server.",
    weight=1.5,
)
def cookie_security(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})

    cookies = parse_set_cookies(resp.headers)
    if not cookies:
        return ctx.outcome("info", None, "check_summary.no_cookies", {}, {"cookies": []})

    issues: list[str] = []
    for cookie in cookies:
        name = cookie["name"]
        if not cookie["secure"] and resp.url.startswith("https://"):
            issues.append(f"{name}: tanpa Secure")
            ctx.finding(
                "no_secure",
                "medium",
                params={"name": name},
                evidence=f"Set-Cookie: {cookie['raw'][:200]}",
                confidence="high",
            )
        if not cookie["httponly"]:
            issues.append(f"{name}: tanpa HttpOnly")
            ctx.finding(
                "no_httponly",
                "low",
                params={"name": name},
                evidence=f"Set-Cookie: {cookie['raw'][:200]}",
                confidence="high",
            )
        if not cookie["samesite"]:
            issues.append(f"{name}: tanpa SameSite")
            ctx.finding(
                "no_samesite",
                "low",
                params={"name": name},
                evidence=f"Set-Cookie: {cookie['raw'][:200]}",
                confidence="medium",
            )
        elif cookie["samesite"].lower() == "none" and not cookie["secure"]:
            issues.append(f"{name}: SameSite=None tanpa Secure")
    score = max(0.0, 100 - len(issues) * 15)
    status = "pass" if not issues else ("warn" if score >= 60 else "fail")
    summary_key = "check_summary.cookies_safe" if not issues else "check_summary.cookies_issues"
    return ctx.outcome(
        status,
        score,
        summary_key,
        {"count": len(issues)},
        {"cookies": cookies, "issues": issues},
    )


@register(
    "cors_policy",
    "Kebijakan CORS",
    "headers",
    "Menguji apakah server memantulkan Origin sembarang atau mengizinkan kredensial lintas origin.",
    weight=1.5,
)
def cors_policy(ctx: CheckContext) -> CheckOutcome:
    origin = "https://aegira-cors-check.invalid"
    resp, err = safe_request(ctx, "GET", ctx.url, headers={"Origin": origin})
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})

    h = header_list(resp.headers)
    acao = h.get("access-control-allow-origin", "")
    acac = h.get("access-control-allow-credentials", "").lower()
    details = {
        "sent_origin": origin,
        "access_control_allow_origin": acao,
        "access_control_allow_credentials": acac,
    }
    if acao == "*":
        if acac == "true":
            ctx.finding("wildcard_creds", "critical", evidence=f"ACAO: {acao}; ACAC: {acac}", confidence="high")
            return ctx.outcome("fail", 10, "check_summary.cors_wildcard_creds", {}, details)
        ctx.finding("wildcard", "low", evidence=f"ACAO: {acao}", confidence="medium")
        return ctx.outcome("warn", 55, "check_summary.cors_wildcard", {}, details)
    if acao == origin:
        if acac == "true":
            ctx.finding("reflect_creds", "high", evidence=f"ACAO: {acao}; ACAC: {acac}", confidence="high")
            return ctx.outcome("fail", 25, "check_summary.cors_reflect_creds", {}, details)
        ctx.finding("reflect", "medium", evidence=f"ACAO: {acao}", confidence="medium")
        return ctx.outcome("warn", 50, "check_summary.cors_reflect", {}, details)
    if acao:
        return ctx.outcome("pass", 100, "check_summary.cors_origin_only", {"origin": acao[:80]}, details)
    return ctx.outcome("pass", 100, "check_summary.cors_none", {}, details)


@register(
    "http_methods",
    "Metode HTTP & Opsi",
    "headers",
    "Memeriksa metode HTTP yang ditawarkan OPTIONS dan menandai metode berisiko yang aktif.",
    weight=1,
)
def http_methods(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "OPTIONS", ctx.url)
    details: dict[str, Any] = {}
    if err or resp is None:
        # fallback: HEAD jika OPTIONS gagal
        resp, err = safe_request(ctx, "HEAD", ctx.url)
        if err or resp is None:
            return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
        details["probe"] = "HEAD"
    else:
        details["probe"] = "OPTIONS"

    allow = header_list(resp.headers).get("allow") or header_list(resp.headers).get("access-control-allow-methods", "")
    methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
    details["status"] = resp.status_code
    details["allow"] = allow[:300]
    details["methods"] = methods
    if not methods:
        return ctx.outcome("info", None, "check_summary.methods_not_disclosed", {}, details)

    allowed_text = " ".join(methods)
    risky = []
    for m in ("TRACE", "PUT", "DELETE", "CONNECT"):
        if any(m in part for part in allowed_text.split()):
            risky.append(m)
    if any(m in allowed_text for m in ("TRACE",)):
        ctx.finding("trace", "medium", evidence=f"Allow: {allow}", confidence="medium")
    if "PUT" in allowed_text or "DELETE" in allowed_text:
        ctx.finding("risky", "low", evidence=f"Allow: {allow}", confidence="low")
    if risky:
        return ctx.outcome("warn", 70, "check_summary.methods_risky", {"methods": ", ".join(risky)}, details)
    return ctx.outcome("pass", 100, "check_summary.methods_risky", {"methods": ", ".join(methods[:8])}, details)


@register(
    "mixed_content",
    "Konten Campuran (Mixed Content)",
    "headers",
    "Memeriksa aset HTTP yang dimuat halaman HTTPS.",
    weight=1,
)
def mixed_content(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    if not resp.url.startswith("https://"):
        return ctx.outcome("info", None, "check_summary.tls_skipped", {}, {"url": resp.url})

    from .http_utils import get_soup

    soup = get_soup(resp.text, ctx.base)
    insecure: list[str] = []
    for tag, attr in (("script", "src"), ("img", "src"), ("link", "href"), ("iframe", "src")):
        for el in soup.find_all(tag):
            value = (el.get(attr) or "").strip()
            if value.lower().startswith("http://"):
                insecure.append(f'<{tag} {attr}="{value[:150]}">')
    details = {"resources": insecure[:20], "count": len(insecure)}
    if insecure:
        ctx.finding(
            "mixed",
            "medium",
            params={"count": len(insecure)},
            evidence="\n".join(insecure[:10]),
            confidence="high",
        )
        return ctx.outcome("warn", 45, "check_summary.mixed_found", {"count": len(insecure)}, details)
    return ctx.outcome("pass", 100, "check_summary.mixed_none", {}, details)
