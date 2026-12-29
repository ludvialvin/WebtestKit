"""Pengecekan kategori recon: konektivitas, HTTPS, fingerprint, file standar."""

from __future__ import annotations

import time
from typing import Any

from .http_utils import (
    detect_tech,
    header_list,
    is_https,
    safe_request,
    text_excerpt,
)
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register


def _prefetch(ctx: CheckContext):
    if ctx.prefetch is not None or ctx.prefetch_error is not None:
        return ctx.prefetch, ctx.prefetch_error
    started = time.perf_counter()
    ctx.prefetch, ctx.prefetch_error = safe_request(ctx, "GET", ctx.url)
    ctx.prefetch_ms = int((time.perf_counter() - started) * 1000)
    return ctx.prefetch, ctx.prefetch_error


@register(
    "http_reachability",
    "Konektivitas & Respons HTTP",
    "recon",
    "Memastikan target dapat diakses dan mencatat status, waktu respons, serta judul halaman.",
    weight=2,
)
def http_reachability(ctx: CheckContext) -> CheckOutcome:
    resp, err = _prefetch(ctx)
    if err:
        ctx.finding(
            "unreachable",
            "high",
            params={"url": ctx.url, "error": err},
            evidence=f"GET {ctx.url} -> {err}",
            confidence="high",
        )
        return ctx.outcome("fail", 0, "check_summary.unreachable", {"error": err}, {"url": ctx.url, "error": err})

    from .http_utils import get_soup

    soup = get_soup(resp.text, ctx.base)
    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
    server = header_list(resp.headers).get("server", "")
    status = resp.status_code
    details: dict[str, Any] = {
        "url": ctx.url,
        "final_url": resp.url,
        "status_code": status,
        "response_ms": ctx.prefetch_ms,
        "content_type": resp.headers.get("Content-Type", ""),
        "content_length": len(resp.content or b""),
        "server": server,
        "title": text_excerpt(title, 200),
        "redirects": [r.headers.get("Location", "") for r in resp.history],
    }
    if status >= 500:
        ctx.finding(
            "server_error",
            "medium",
            params={"status": status, "url": resp.url},
            evidence=f"HTTP {status} from {resp.url}",
            confidence="high",
        )
        return ctx.outcome("fail", 35, "check_summary.http_error", {"status": status}, details)
    if status >= 400:
        ctx.finding(
            "client_error",
            "low",
            params={"status": status, "url": resp.url},
            evidence=f"HTTP {status} from {resp.url}",
            confidence="medium",
        )
        return ctx.outcome("warn", 60, "check_summary.http_status", {"status": status}, details)
    return ctx.outcome(
        "pass",
        100,
        "check_summary.http_ok",
        {"status": status, "ms": ctx.prefetch_ms},
        details,
    )


@register(
    "https_enforcement",
    "Pemaksaan HTTPS",
    "recon",
    "Memeriksa apakah versi HTTP mengarahkan ke HTTPS dan tidak menyajikan konten tanpa enkripsi.",
    weight=2,
)
def https_enforcement(ctx: CheckContext) -> CheckOutcome:
    details: dict[str, Any] = {"target_scheme": ctx.scheme}
    if not is_https(ctx.url):
        ctx.finding(
            "plain_http",
            "high",
            params={"url": ctx.url},
            evidence=f"Target URL: {ctx.url}",
            confidence="high",
        )
        details["http_url"] = ctx.url
        return ctx.outcome("fail", 20, "check_summary.https_missing", {}, details)

    http_url = "http://" + ctx.base.split("://", 1)[-1]
    resp, err = safe_request(ctx, "GET", http_url)
    if err:
        details["http_probe"] = f"unreachable: {err}"
        return ctx.outcome("pass", 100, "check_summary.https_not_served", {}, details)
    details["http_status"] = resp.status_code
    details["http_redirect"] = resp.url
    if resp.url.lower().startswith("https://"):
        return ctx.outcome("pass", 100, "check_summary.https_redirect", {}, details)
    if resp.status_code in (400, 403, 404, 426):
        return ctx.outcome("pass", 95, "check_summary.http_rejects", {"status": resp.status_code}, details)
    ctx.finding(
        "no_redirect",
        "medium",
        params={"url": http_url, "status": resp.status_code},
        evidence=f"{http_url} returned HTTP {resp.status_code} without an HTTPS redirect",
        confidence="high",
    )
    return ctx.outcome("warn", 55, "check_summary.http_serves", {}, details)


@register(
    "tech_fingerprint",
    "Fingerprint Teknologi",
    "recon",
    "Mengidentifikasi server, kerangka kerja, dan pustaka yang terdeteksi dari header dan HTML.",
    weight=1,
    default_enabled=True,
)
def tech_fingerprint(ctx: CheckContext) -> CheckOutcome:
    resp, err = _prefetch(ctx)
    if err or resp is None:
        return ctx.outcome("info", None, "check_summary.no_fingerprint", {}, {"error": err})
    headers = header_list(resp.headers)
    tech = detect_tech(resp.headers, resp.text)
    from .http_utils import get_soup

    soup = get_soup(resp.text, ctx.base)
    generator = ""
    gen = soup.find("meta", attrs={"name": "generator"})
    if gen and gen.get("content"):
        generator = str(gen.get("content")).strip()
    details = {
        "technologies": tech,
        "server": headers.get("server", ""),
        "x_powered_by": headers.get("x-powered-by", ""),
        "generator": generator,
        "cookies": sorted({c.split("=", 1)[0].strip() for c in headers.get("set-cookie", "").split(",") if "=" in c}),
    }
    if not tech and not headers.get("server"):
        return ctx.outcome("info", None, "check_summary.no_fingerprint", {}, details)
    label = ", ".join(tech[:6]) or headers.get("server", "unknown")
    return ctx.outcome("info", None, "check_summary.detected", {"label": label}, details)


@register(
    "robots_security_txt",
    "robots.txt & security.txt",
    "recon",
    "Mengambil robots.txt dan security.txt, serta menandai path sensitif yang terbuka di robots.txt.",
    weight=1,
)
def robots_security_txt(ctx: CheckContext) -> CheckOutcome:
    details: dict[str, Any] = {}
    score_parts: list[float] = []

    robots, robots_err = safe_request(ctx, "GET", ctx.base + "/robots.txt")
    robots_body = ""
    if (
        robots is not None
        and robots.status_code == 200
        and "html" not in robots.headers.get("Content-Type", "").lower()
    ):
        robots_body = robots.text[:20000]
        details["robots"] = {
            "status": robots.status_code,
            "length": len(robots_body),
            "preview": text_excerpt(robots_body, 400),
        }
        disallows = [
            line.split(":", 1)[1].strip()
            for line in robots_body.splitlines()
            if line.lower().startswith("disallow:") and line.split(":", 1)[1].strip()
        ]
        details["disallow_count"] = len(disallows)
        details["disallow_sample"] = disallows[:15]
        suspicious = [
            p
            for p in disallows
            if any(k in p.lower() for k in ("admin", "backup", "config", "private", "db", "sql", "secret"))
        ]
        if suspicious:
            ctx.finding(
                "sensitive_paths",
                "low",
                params={"paths": ", ".join(suspicious[:10])},
                evidence="Path: " + ", ".join(suspicious[:10]),
                confidence="medium",
            )
            score_parts.append(70)
        else:
            score_parts.append(100)
    else:
        details["robots"] = {"status": robots.status_code if robots is not None else None, "error": robots_err}

    sec, sec_err = safe_request(ctx, "GET", ctx.base + "/.well-known/security.txt")
    if sec is not None and sec.status_code == 200 and "BEGIN" not in sec.text[:100]:
        details["security_txt"] = {"status": 200, "present": True, "preview": text_excerpt(sec.text, 300)}
    else:
        details["security_txt"] = {
            "present": False,
            "status": sec.status_code if sec is not None else None,
            "error": sec_err,
        }

    if not details.get("security_txt", {}).get("present"):
        ctx.finding("no_security_txt", "info", confidence="low")

    score = sum(score_parts) / len(score_parts) if score_parts else 90
    status = "pass" if score >= 95 else ("warn" if score >= 70 else "info")
    summary_key = (
        "check_summary.robots_checked_security_txt"
        if details.get("security_txt", {}).get("present")
        else "check_summary.robots_checked"
    )
    return ctx.outcome(status, score, summary_key, {}, details)
