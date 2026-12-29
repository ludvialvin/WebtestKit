"""Tes berbasis fixture (mock HTTP) untuk modul pemeriksaan.

Tidak memakai jaringan: MockProbe mengembalikan respons palsu sehingga hasil
check deterministik dan cepat.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner_fixtures import FakeResponse, make_context  # noqa: E402

from app.scanner import get_check  # noqa: E402


def run_check(check_id: str, routes, url: str = "https://example.com/", config=None):
    ctx = make_context(routes, url=url, config=config)
    ctx.current_check = check_id
    spec = get_check(check_id)
    assert spec is not None, check_id
    outcome = spec.func(ctx)
    return ctx, outcome


def _ok_html(
    headers: dict[str, str] | None = None, body: str = "<html><head><title>T</title></head><body>x</body></html>"
):
    h = {"Content-Type": "text/html", "Server": "nginx"}
    if headers:
        h.update(headers)
    return FakeResponse(200, body, h)


# ---------------------------------------------------------------------------
# Clickjacking / headers
# ---------------------------------------------------------------------------
def test_clickjacking_detects_missing_and_present():
    ctx, res = run_check("clickjacking", lambda m, u: _ok_html() if u.endswith("/") else None)
    assert res.status == "fail" and res.summary_key == "check_summary.clickjacking_unprotected"
    assert any(f.variant == "no_protection" for f in ctx.findings)

    ctx, res = run_check("clickjacking", lambda m, u: _ok_html({"X-Frame-Options": "DENY"}))
    assert res.status == "pass" and not ctx.findings

    ctx, res = run_check("clickjacking", lambda m, u: _ok_html({"Content-Security-Policy": "frame-ancestors 'none'"}))
    assert res.status == "pass"


def test_cache_headers_public_on_sensitive_page():
    body = "<html><body><form><input name='password'>Login</form></body></html>"
    ctx, res = run_check("cache_headers", lambda m, u: _ok_html({"Cache-Control": "public, max-age=3600"}, body))
    assert res.status == "warn"
    assert any(f.variant == "cache_sensitive" for f in ctx.findings)

    ctx, res = run_check("cache_headers", lambda m, u: _ok_html({"Cache-Control": "no-store"}, body))
    assert res.status == "pass"


def test_host_header_injection_reflection():
    ctx, res = run_check(
        "host_header_injection",
        lambda m, u: _ok_html({}, "<html>aegira-hostcheck.invalid</html>"),
    )
    assert res.status == "warn"
    assert any(f.variant == "reflected" for f in ctx.findings)

    ctx, res = run_check("host_header_injection", lambda m, u: _ok_html({}, "<html>clean</html>"))
    assert res.status == "pass"


# ---------------------------------------------------------------------------
# Web ekstra
# ---------------------------------------------------------------------------
def test_jwt_inspection_alg_none_and_valid():
    header_none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0."
    body = f"<html><script>const t='{header_none}'</script></html>"
    ctx, res = run_check("jwt_inspection", lambda m, u: _ok_html({}, body))
    assert res.status == "fail"
    assert any(f.variant == "alg_none" for f in ctx.findings)

    ctx, res = run_check("jwt_inspection", lambda m, u: _ok_html({}, "<html>no tokens</html>"))
    assert res.status == "info"


def test_waf_cdn_detection():
    ctx, res = run_check("waf_cdn_detection", lambda m, u: _ok_html({"CF-Ray": "abc123", "Server": "cloudflare"}))
    assert res.summary_key == "check_summary.waf_present"
    ctx, res = run_check("waf_cdn_detection", lambda m, u: _ok_html({"Server": "nginx"}))
    assert res.summary_key == "check_summary.no_waf"
    assert any(f.variant == "no_waf" for f in ctx.findings)


def test_sitemap_crawl():
    sitemap = "<urlset><url><loc>https://example.com/a</loc></url><url><loc>https://example.com/b</loc></url></urlset>"
    ctx, res = run_check(
        "sitemap_crawl",
        lambda m, u: (
            FakeResponse(200, sitemap, {"Content-Type": "application/xml"}) if u.endswith("/sitemap.xml") else None
        ),
    )
    assert res.summary_key == "check_summary.sitemap_found"
    assert res.summary_params["count"] == 2

    ctx, res = run_check("sitemap_crawl", lambda m, u: FakeResponse(404, "no"))
    assert res.summary_key == "check_summary.no_sitemap"


def test_graphql_introspection():
    ctx, res = run_check(
        "graphql_introspection",
        lambda m, u: (
            FakeResponse(200, '{"data":{"__schema":{"types":[]}}}', {"Content-Type": "application/json"})
            if u.endswith("/graphql")
            else None
        ),
    )
    assert res.status == "fail" and any(f.variant == "introspection" for f in ctx.findings)

    ctx, res = run_check("graphql_introspection", lambda m, u: FakeResponse(404, "nope"))
    assert res.summary_key == "check_summary.graphql_absent"


def test_open_storage_bucket_detects_listing():
    page = '<html><a href="https://my-bucket.s3.amazonaws.com/file">file</a></html>'
    listing = "<ListBucketResult><Name>my-bucket</Name></ListBucketResult>"

    def routes(method, url):
        if url.endswith(".amazonaws.com") and "/file" not in url:
            return FakeResponse(200, listing, {"Content-Type": "application/xml"})
        if url.endswith("/"):
            return _ok_html({}, page)
        return None

    ctx, res = run_check("open_storage_bucket", routes)
    assert res.status == "fail"
    assert any(f.variant == "bucket_open" for f in ctx.findings)


# ---------------------------------------------------------------------------
# CVE & basic auth
# ---------------------------------------------------------------------------
def test_vulnerable_component_matches_cve():
    body = "<html><script src='/wp-content/plugins/x'></script><meta name='generator' content='WordPress 5.9'></html>"
    headers = {"X-Powered-By": "PHP/7.4.1", "Server": "Apache/2.4.41"}
    ctx, res = run_check("vulnerable_component", lambda m, u: _ok_html(headers, body))
    assert res.status == "fail"
    variants = [f.variant for f in ctx.findings]
    assert "outdated" in variants
    # WordPress 5.9 dan Apache 2.4.41 keduanya di rentang rentan
    assert len(ctx.findings) >= 2


def test_basic_auth_over_http():
    def routes(method, url):
        return FakeResponse(401, "", {"WWW-Authenticate": 'Basic realm="Restricted"'})

    ctx, res = run_check("basic_auth_hardening", routes, url="http://example.com/")
    assert res.status == "fail"
    assert any(f.variant == "basic_over_http" for f in ctx.findings)

    ctx, res = run_check("basic_auth_hardening", routes, url="https://example.com/")
    assert res.status == "warn"
    assert any(f.variant == "basic_auth" for f in ctx.findings)


# ---------------------------------------------------------------------------
# DNS tambahan (mock dnspython)
# ---------------------------------------------------------------------------
def test_dns_caa_and_dnssec_use_resolver(monkeypatch):
    """Uji dns_caa/dnssec dengan resolver palsu, tanpa jaringan."""
    import dns.resolver

    class FakeAnswer:
        def __init__(self, values):
            self._values = values

        def __iter__(self):
            return iter(self._values)

        def __len__(self):
            return len(self._values)

    def fake_resolve(self, name, rtype, *a, **k):
        if rtype == "CAA":
            raise dns.resolver.NoAnswer()
        if rtype == "DNSKEY":
            raise dns.resolver.NoAnswer()
        if rtype == "DS":
            raise dns.resolver.NoAnswer()
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    ctx, res = run_check("dns_caa", lambda m, u: None, url="https://example.com/")
    assert res.status == "warn" and any(f.variant == "caa_missing" for f in ctx.findings)

    ctx, res = run_check("dnssec", lambda m, u: None, url="https://example.com/")
    assert res.status == "warn" and any(f.variant == "dnssec_missing" for f in ctx.findings)


# ---------------------------------------------------------------------------
# Cek lama (regresi cepat lewat fixture)
# ---------------------------------------------------------------------------
def test_security_headers_and_cookie_fixture():
    ctx, res = run_check(
        "security_headers",
        lambda m, u: _ok_html({}, "<html><body>ok</body></html>"),
    )
    assert res.status == "fail"
    assert len(ctx.findings) >= 4
    titles = [f.variant for f in ctx.findings]
    assert titles.count("missing") >= 4


def test_cors_policy_fixture():
    ctx, res = run_check(
        "cors_policy",
        lambda m, u: _ok_html({"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}),
    )
    assert res.status == "fail"
    assert any(f.variant == "wildcard_creds" for f in ctx.findings)

    ctx, res = run_check("cors_policy", lambda m, u: _ok_html({}))
    assert res.status == "pass"


def test_xss_and_sqli_fixtures():
    def routes(method, url):
        # payload XSS dikirim percent-encoded oleh set_query_param
        if "q=%22%3E%3Cscript" in url:
            return FakeResponse(200, '<html>Hasil: "><script>alert(1)</script></html>', {"Content-Type": "text/html"})
        if "q=%27" in url:
            return FakeResponse(500, "You have an error in your SQL syntax", {"Content-Type": "text/html"})
        if "/search" in url:
            return _ok_html({}, '<a href="/search?q=x">s</a>')
        return None

    ctx, res = run_check("xss_reflected", routes, url="https://example.com/search?q=test")
    assert res.status == "fail"
    ctx, res = run_check("sqli_error_based", routes, url="https://example.com/search?q=test")
    assert res.status == "fail"
    assert any(f.variant == "sqli" for f in ctx.findings)
