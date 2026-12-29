"""Pengecekan web tingkat lanjut.

Meliputi: JWT, deteksi WAF/CDN, sitemap & tautan internal, kebijakan cache,
host header injection, GraphQL, object storage terbuka, dan clickjacking.
Semua pemeriksaan non-destruktif dan hanya membaca respons.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from .http_utils import header_list, safe_request
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")
SITEMAP_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)

WAF_SIGNATURES = {
    "Cloudflare": ["cloudflare", "cf-ray", "__cf_bm"],
    "AWS WAF": ["awswaf", "x-amzn-requestid"],
    "Akamai": ["akamai", "ak-bmsc"],
    "Incapsula/Imperva": ["incap_ses", "visid_incap", "x-iinfo"],
    "F5 BIG-IP": ["bigipserver", "ts01"],
    "Sucuri": ["sucuri", "x-sucuri-id"],
    "Fastly": ["x-fastly-request-id", "fastly"],
    "Varnish": ["x-varnish", "via: 1.1 varnish"],
    "ModSecurity": ["mod_security", "modsecurity"],
    "Wordfence": ["wordfence"],
}

CDN_SIGNATURES = [
    "cf-ray",
    "x-amz-cf-id",
    "x-cdn",
    "x-served-by",
    "x-cache",
    "x-fastly-request-id",
    "x-azure-ref",
    "akamai",
]


def _decode_jwt_segment(segment: str) -> dict[str, Any] | None:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


@register(
    "jwt_inspection",
    "JWTs on the Page",
    "web",
    "Memeriksa JWT yang tampak di halaman/penyimpanan: algoritma none, masa berlaku, dan klaim sensitif.",
    weight=1.5,
)
def jwt_inspection(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    tokens = list(dict.fromkeys(JWT_RE.findall(resp.text or "")))[:5]
    details: dict[str, Any] = {"tokens_found": len(tokens), "inspected": []}
    issues = 0
    for token in tokens:
        parts = token.split(".")
        header = _decode_jwt_segment(parts[0]) if parts else None
        payload = _decode_jwt_segment(parts[1]) if len(parts) > 1 else None
        info = {"alg": (header or {}).get("alg"), "has_exp": bool(payload and "exp" in payload)}
        details["inspected"].append(info)
        if (header or {}).get("alg", "").lower() == "none":
            issues += 1
            ctx.finding("alg_none", "critical", evidence=token[:120], confidence="high")
        if payload and "exp" not in payload:
            issues += 1
            ctx.finding("no_expiry", "low", params={"alg": (header or {}).get("alg", "?")}, confidence="medium")
    if not tokens:
        return ctx.outcome("info", None, "check_summary.no_tokens", {}, details)
    if issues:
        return ctx.outcome("fail", 35, "check_summary.jwt_issues", {"count": issues}, details)
    return ctx.outcome("pass", 100, "check_summary.jwt_ok", {"count": len(tokens)}, details)


@register(
    "waf_cdn_detection",
    "WAF / CDN Detection",
    "recon",
    "Mendeteksi keberadaan WAF/CDN dari header respons dan membedakan jenisnya.",
    weight=1,
)
def waf_cdn_detection(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    headers = header_list(resp.headers)
    header_text = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
    waf = [name for name, sigs in WAF_SIGNATURES.items() if any(s in header_text for s in sigs)]
    cdn = sorted({s for s in CDN_SIGNATURES if s in header_text})
    details = {"waf": waf, "cdn": cdn, "server": headers.get("server", "")}
    if waf:
        return ctx.outcome("info", None, "check_summary.waf_present", {"names": ", ".join(waf)}, details)
    ctx.finding("no_waf", "info", confidence="low")
    return ctx.outcome("info", None, "check_summary.no_waf", {}, details)


@register(
    "sitemap_crawl",
    "Sitemap & Internal Links",
    "recon",
    "Membaca sitemap.xml dan mengumpulkan tautan internal untuk memperluas cakupan pemetaan.",
    weight=1,
)
def sitemap_crawl(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.base + "/sitemap.xml")
    urls: list[str] = []
    found = False
    if resp is not None and resp.status_code == 200 and "<loc" in resp.text.lower():
        found = True
        urls = [u for u in SITEMAP_RE.findall(resp.text)][:200]
    details: dict[str, Any] = {"sitemap_found": found, "urls": urls[:25], "count": len(urls)}
    if found:
        return ctx.outcome("info", None, "check_summary.sitemap_found", {"count": len(urls)}, details)
    ctx.finding("no_sitemap", "info", confidence="low")
    return ctx.outcome("info", None, "check_summary.no_sitemap", {}, details)


@register(
    "cache_headers",
    "Cache Policy on Sensitive Responses",
    "headers",
    "Memeriksa apakah halaman yang tampak memuat data sensitif diberi instruksi cache yang aman.",
    weight=1,
)
def cache_headers(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    h = header_list(resp.headers)
    cache = h.get("cache-control", "")
    body = (resp.text or "").lower()
    sensitive_markers = ("password", "csrf", "token", "session", "login", "checkout", "account", "login")
    sensitive = any(m in body for m in sensitive_markers)
    details = {"cache_control": cache[:220], "sensitive_page": sensitive}
    if not cache:
        if sensitive:
            ctx.finding("no_cache_control", "medium", confidence="medium")
            return ctx.outcome("warn", 65, "check_summary.cache_missing", {}, details)
        return ctx.outcome("info", None, "check_summary.cache_missing", {}, details)
    cache_low = cache.lower()
    if (
        sensitive
        and ("public" in cache_low or "max-age" in cache_low)
        and "no-store" not in cache_low
        and "private" not in cache_low
    ):
        ctx.finding("cache_sensitive", "medium", params={"cache_control": cache[:120]}, confidence="medium")
        return ctx.outcome("warn", 60, "check_summary.cache_public_sensitive", {}, details)
    return ctx.outcome("pass", 100, "check_summary.cache_ok", {}, details)


@register(
    "host_header_injection",
    "Host Header Injection",
    "headers",
    "Menguji apakah server mempercayai header Host/X-Forwarded-Host sembarang dan memantulkannya.",
    weight=1,
)
def host_header_injection(ctx: CheckContext) -> CheckOutcome:
    evil = "aegira-hostcheck.invalid"
    resp, err = safe_request(ctx, "GET", ctx.url, headers={"X-Forwarded-Host": evil})
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    body = resp.text or ""
    reflected = evil in body
    # juga cek redirect yang memakai host attacker
    details = {"forwarded_host_reflected": reflected, "status": resp.status_code}
    if reflected:
        ctx.finding("reflected", "medium", confidence="medium")
        return ctx.outcome("warn", 50, "check_summary.host_reflected", {}, details)
    return ctx.outcome("pass", 100, "check_summary.host_safe", {}, details)


@register(
    "graphql_introspection",
    "GraphQL Endpoint",
    "web",
    "Memeriksa apakah endpoint /graphql mengaktifkan introspection sehingga skema dapat dibaca publik.",
    weight=1.5,
)
def graphql_introspection(ctx: CheckContext) -> CheckOutcome:
    url = ctx.base + "/graphql"
    query = {"query": "{ __schema { types { name } } }"}
    resp, err = safe_request(ctx, "POST", url, json=query)
    details = {"url": url}
    if err or resp is None:
        return ctx.outcome("info", None, "check_summary.graphql_absent", {}, details)
    details["status"] = resp.status_code
    if resp.status_code == 200 and "__schema" in resp.text:
        details["introspection"] = True
        ctx.finding("introspection", "medium", evidence="POST /graphql -> __schema terbuka", confidence="high")
        return ctx.outcome("fail", 40, "check_summary.graphql_introspection", {}, details)
    details["introspection"] = False
    if resp.status_code in (400, 405, 415, 404):
        return ctx.outcome("info", None, "check_summary.graphql_absent", {}, details)
    return ctx.outcome("pass", 100, "check_summary.graphql_disabled", {}, details)


@register(
    "open_storage_bucket",
    "Open Storage Bucket",
    "exposure",
    "Mengenali tautan ke bucket S3/Azure Blob pada halaman dan memeriksa apakah dapat diakses publik.",
    weight=1.5,
)
def open_storage_bucket(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    body = resp.text or ""
    candidates = set(re.findall(r"https?://([a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com)", body, re.I))
    candidates |= set(re.findall(r"https?://([a-z0-9-]+\.blob\.core\.windows\.net)", body, re.I))
    details: dict[str, Any] = {"buckets_found": sorted(candidates)[:20]}
    exposed = 0
    for host in sorted(candidates)[:10]:
        bucket_url = "https://" + host
        r, e = safe_request(ctx, "GET", bucket_url)
        if e or r is None:
            continue
        text = (r.text or "")[:5000]
        if r.status_code == 200 and (
            "<listbucketresult" in text.lower() or "list bucket" in text.lower() or "enumeration" in text.lower()
        ):
            exposed += 1
            ctx.finding(
                "bucket_open",
                "high",
                params={"url": bucket_url},
                evidence=f"{bucket_url} -> HTTP 200 (listing)",
                confidence="high",
            )
    if exposed:
        return ctx.outcome("fail", 20, "check_summary.bucket_open", {"count": exposed}, details)
    if candidates:
        return ctx.outcome("pass", 100, "check_summary.bucket_closed", {}, details)
    return ctx.outcome("info", None, "check_summary.no_buckets", {}, details)


@register(
    "clickjacking",
    "Clickjacking Protection",
    "headers",
    "Memeriksa perlindungan framing: X-Frame-Options atau directive frame-ancestors pada CSP.",
    weight=1,
)
def clickjacking(ctx: CheckContext) -> CheckOutcome:
    resp, err = safe_request(ctx, "GET", ctx.url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    h = header_list(resp.headers)
    xfo = h.get("x-frame-options", "")
    csp = h.get("content-security-policy", "")
    frame_ancestors = "frame-ancestors" in csp.lower()
    details = {"x_frame_options": xfo[:120], "frame_ancestors": frame_ancestors}
    if frame_ancestors:
        return ctx.outcome("pass", 100, "check_summary.frame_ancestors", {}, details)
    if xfo:
        return ctx.outcome("pass", 100, "check_summary.xfo_present", {"value": xfo[:80]}, details)
    ctx.finding("no_protection", "medium", confidence="high")
    return ctx.outcome("fail", 35, "check_summary.clickjacking_unprotected", {}, details)
