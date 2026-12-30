"""Tes crawler & mesin injeksi berbasis MockProbe (tanpa jaringan)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from scanner_fixtures import FakeResponse, make_context  # noqa: E402

from app.scanner import get_check  # noqa: E402
from app.scanner.crawler import crawl  # noqa: E402
from app.scanner.injection import InjectionSurface  # noqa: E402


def _html(body: str):
    return FakeResponse(200, body, {"Content-Type": "text/html"})


def test_crawl_follows_same_origin_links_and_forms():
    def routes(method, url):
        if url.endswith("/"):
            return _html(
                '<a href="/a">A</a><a href="/b?x=1">B</a><a href="https://other.test/x">ext</a>'
                '<a href="/img/logo.png">img</a><form action="/login" method="post">'
                '<input name="user"><input type="password" name="pass"></form>'
            )
        if url.endswith("/a"):
            return _html('<a href="/a/deep">deep</a>')
        if url.endswith("/a/deep"):
            return _html("<p>deep</p>")
        if "/b" in url:
            return _html("<p>b</p>")
        return FakeResponse(404, "nf")

    ctx = make_context(routes, url="https://example.com/", config={"crawl_depth": 2, "crawl_max_urls": 20})
    result = crawl(ctx)
    assert "https://example.com/" in result.urls
    assert "https://example.com/a" in result.urls
    assert any(u.startswith("https://example.com/b") for u in result.urls)
    assert not any("other.test" in u for u in result.urls)  # beda origin
    assert not any(u.endswith(".png") for u in result.urls)  # aset diabaikan
    assert any(f["action"].endswith("/login") for f in result.forms)


def test_crawl_respects_depth_and_limit():
    def routes(method, url):
        if url.endswith("/"):
            return _html('<a href="/1">1</a>')
        if url.endswith("/1"):
            return _html('<a href="/2">2</a>')
        if url.endswith("/2"):
            return _html('<a href="/3">3</a>')
        return _html("<p>end</p>")

    ctx = make_context(routes, url="https://example.com/", config={"crawl_depth": 1, "crawl_max_urls": 10})
    result = crawl(ctx)
    assert "https://example.com/1" in result.urls
    assert "https://example.com/2" not in result.urls  # depth 1 -> tidak ikut


def test_injection_surface_detects_xss_reflection():
    def routes(method, url):
        if "q=" in url:
            from urllib.parse import unquote

            val = unquote(url.split("q=", 1)[1].split("&", 1)[0])
            return _html(f"<html><body>Hasil: {val}</body></html>")
        return _html('<a href="/search?q=test">s</a>')

    ctx = make_context(routes, url="https://example.com/search?q=test", config={"crawl_depth": 1})
    ctx.current_check = "injection_xss_deep"
    outcome = get_check("injection_xss_deep").func(ctx)
    assert outcome.status == "fail"
    assert any(f.variant == "reflected" for f in ctx.findings)


def test_injection_surface_detects_sqli_error():
    def routes(method, url):
        if "id=" in url and ("%27" in url or "'" in url):
            return FakeResponse(500, "You have an error in your SQL syntax", {"Content-Type": "text/html"})
        if "/item" in url:
            return _html("<p>item</p>")
        return _html("<p>ok</p>")

    ctx = make_context(routes, url="https://example.com/item?id=5", config={"crawl_depth": 1})
    ctx.current_check = "injection_sqli_deep"
    outcome = get_check("injection_sqli_deep").func(ctx)
    assert outcome.status == "fail"
    assert any(f.variant == "sqli" for f in ctx.findings)


def test_injection_ssti_detection():
    def routes(method, url):
        from urllib.parse import unquote

        if "name=" in url:
            val = unquote(url.split("name=", 1)[1].split("&", 1)[0])
            if "{{7*7}}" in val:
                return _html("<html>Hasil: 49</html>")
            return _html(f"<html>Hasil: {val}</html>")
        return _html('<a href="/hello?name=world">hello</a>')

    ctx = make_context(routes, url="https://example.com/hello?name=world", config={"crawl_depth": 1})
    ctx.current_check = "injection_ssti"
    outcome = get_check("injection_ssti").func(ctx)
    assert outcome.status == "fail"
    assert any(f.variant == "ssti" for f in ctx.findings)


def test_injection_lfi_detection_only_on_file_params():
    def routes(method, url):
        from urllib.parse import unquote

        decoded = unquote(url)
        if "file=" in url and "etc/passwd" in decoded:
            return _html("root:x:0:0:root:/root:/bin/bash")
        return _html("<p>ok</p>")

    ctx = make_context(routes, url="https://example.com/view?file=report.pdf", config={"crawl_depth": 1})
    ctx.current_check = "injection_lfi"
    outcome = get_check("injection_lfi").func(ctx)
    assert outcome.status == "fail"
    assert any(f.variant == "lfi" for f in ctx.findings)


def test_auth_cookie_and_headers_applied_to_session():
    from app.scanner.probe import HttpProbe

    probe = HttpProbe({"auth_cookie": "sessionid=abc123; csrftoken=xyz", "auth_headers": {"Authorization": "Bearer T"}})
    assert probe.session.cookies.get("sessionid") == "abc123"
    assert probe.session.cookies.get("csrftoken") == "xyz"
    assert probe.session.headers.get("Authorization") == "Bearer T"


def test_active_injection_disabled_skips():
    ctx = make_context(
        lambda m, u: _html("<p>x</p>"), url="https://example.com/?a=1", config={"active_injection": False}
    )
    ctx.current_check = "injection_xss_deep"
    outcome = get_check("injection_xss_deep").func(ctx)
    assert outcome.status == "info"
    assert outcome.summary_key == "check_summary.skipped_limit"


def test_surface_dataclass_defaults():
    s = InjectionSurface(url="https://x/?a=1", method="GET", param="a")
    assert s.base_value == "1"
