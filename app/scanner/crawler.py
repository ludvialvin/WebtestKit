"""Crawler internal untuk memperluas cakupan scan (mendekati spider ZAP).

Crawler melakukan *breadth-first* dari halaman awal dengan batasan ketat:
kedalaman, jumlah URL, dan tetap pada origin yang sama. Hasilnya digunakan
oleh check dynamic (XSS/SQLi/injeksi) agar tidak hanya menguji halaman utama.

Semua request melewati ``ctx.probe`` sehingga batas ``max_requests`` dan sesi
(auth/header) tetap berlaku.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

from .http_utils import extract_forms, get_soup, safe_request

ASSET_EXT = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".css",
    ".js",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".pdf",
    ".zip",
)


@dataclass
class CrawlResult:
    urls: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    params: list[dict[str, Any]] = field(default_factory=list)
    errors: int = 0
    truncated: bool = False


def _same_origin(base: str, url: str) -> bool:
    a, b = urlparse(base), urlparse(url)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def _skip(url: str) -> bool:
    path = urlparse(url).path.lower()
    if any(path.endswith(ext) for ext in ASSET_EXT):
        return True
    return "#" in path or "logout" in url.lower() or "signout" in url.lower()


def crawl(
    ctx: Any, start_url: str | None = None, max_depth: int | None = None, max_urls: int | None = None
) -> CrawlResult:
    """Telusuri aplikasi mulai dari ``start_url`` (default halaman target).

    Parameter diambil dari ``ctx.config`` (``crawl_depth``, ``crawl_max_urls``)
    bila tidak diberikan eksplisit.
    """
    base = start_url or ctx.url
    depth_limit = max_depth if max_depth is not None else int(ctx.config.get("crawl_depth", 2))
    url_limit = max_urls if max_urls is not None else int(ctx.config.get("crawl_max_urls", 40))
    result = CrawlResult()
    if depth_limit <= 0 or url_limit <= 0:
        return result

    seen: set[str] = set()
    queue: list[tuple[str, int]] = [(base, 0)]
    while queue:
        url, depth = queue.pop(0)
        normalized = url.split("#")[0]
        if normalized in seen or _skip(normalized):
            continue
        if not _same_origin(base, normalized):
            continue
        seen.add(normalized)
        if len(result.urls) >= url_limit:
            result.truncated = True
            break
        response, err = safe_request(ctx, "GET", normalized)
        if err or response is None:
            result.errors += 1
            continue
        result.urls.append(normalized)

        ctype = (response.headers.get("Content-Type") or "").lower()
        if "html" not in ctype and "xml" not in ctype:
            continue
        html = response.text or ""

        for form in extract_forms(html, normalized):
            result.forms.append(form)
            result.params.append(
                {
                    "url": form["action"],
                    "method": form["method"],
                    "kind": "form",
                    "fields": [i["name"] for i in form["inputs"]],
                }
            )

        parsed = urlparse(normalized)
        if parsed.query:
            result.params.append(
                {
                    "url": normalized,
                    "method": "GET",
                    "kind": "query",
                    "fields": [p.split("=")[0] for p in parsed.query.split("&") if p],
                }
            )

        if depth >= depth_limit:
            continue
        soup = get_soup(html, normalized)
        for anchor in soup.find_all("a", href=True):
            href = (anchor.get("href") or "").strip()
            if not href or href.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
                continue
            nxt = urljoin(normalized, href).split("#")[0]
            if nxt not in seen and _same_origin(base, nxt):
                queue.append((nxt, depth + 1))
    return result
