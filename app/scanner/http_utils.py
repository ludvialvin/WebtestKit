"""Helper HTTP/DNS/HTML yang dipakai modul pengecekan."""

from __future__ import annotations

import ipaddress
import json
import random
import re
import socket
import string
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def normalize_target(raw: str) -> tuple[str, str]:
    """Kembalikan (url, host). Tambahkan skema bila belum ada."""
    value = (raw or "").strip()
    if not value:
        raise ValueError("URL tidak boleh kosong")
    if "://" not in value:
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Hanya mendukung skema http/https")
    host = parsed.hostname or ""
    if not host:
        raise ValueError("Host tidak valid")
    if "/" not in value.split("://", 1)[1]:
        value = value.rstrip("/")
    return value, host.lower()


def is_private_host(host: str) -> bool:
    """Deteksi host lokal/privat untuk peringatan scope."""
    if not host:
        return True
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.endswith(".local") or host.endswith(".internal") or host.endswith(".lan")
    return any(ip in net for net in PRIVATE_NETS)


def resolve_ips(host: str, timeout: float = 3.0) -> list[str]:
    """Resolusi A/AAAA via getaddrinfo dengan timeout best-effort."""
    if not host:
        return []
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    finally:
        socket.setdefaulttimeout(old)
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    return ips


def header_get(headers: Any, name: str) -> str | None:
    if headers is None:
        return None
    try:
        value = headers.get(name)
    except Exception:
        value = None
    return value


def header_list(headers: Any) -> dict[str, str]:
    """Ubah header respons menjadi dict huruf kecil, gabungkan duplikat."""
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        low = key.lower()
        if low in out:
            out[low] = out[low] + ", " + value
        else:
            out[low] = value
    return out


def parse_set_cookies(headers: Any) -> list[dict[str, Any]]:
    """Ambil atribut cookie dari semua header Set-Cookie."""
    cookies: list[dict[str, Any]] = []
    try:
        raw_values = headers.getlist("Set-Cookie")  # type: ignore[attr-defined]
    except Exception:
        raw_values = []
        single = header_get(headers, "Set-Cookie")
        if single:
            raw_values = [single]
    for raw in raw_values:
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name, _, value = parts[0].partition("=")
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1] if "=" in p else "")
                 for p in parts[1:]}
        cookies.append(
            {
                "name": name.strip(),
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": attrs.get("samesite", ""),
                "path": attrs.get("path", ""),
                "domain": attrs.get("domain", ""),
                "expires": attrs.get("expires", ""),
                "max_age": attrs.get("max-age", ""),
                "raw": raw,
            }
        )
    return cookies


def get_soup(html: str, base_url: str) -> BeautifulSoup:
    return BeautifulSoup(html or "", "html.parser")


def text_excerpt(text: str, limit: int = 600) -> str:
    if not text:
        return ""
    collapsed = re.sub(r"\s+", " ", text).strip()
    return collapsed[:limit] + ("…" if len(collapsed) > limit else "")


def redact_secrets(text: str, limit: int = 500) -> str:
    """Sensor nilai yang mirip rahasia sebelum disimpan ke temuan."""
    if not text:
        return ""
    out = re.sub(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth)"
        r"(\s*[:=]\s*)([^\s'\"&,;]{4,})",
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)[:4]}***REDACTED***",
        text,
    )
    out = re.sub(r"\b[A-Za-z0-9+/=_-]{40,}\b", lambda m: m.group(0)[:6] + "***REDACTED***", out)
    return out[:limit]


def canary(prefix: str = "pkit") -> str:
    rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
    return f"{prefix}{rand}"


def set_query_param(url: str, key: str, value: str) -> str:
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    replaced = False
    new_query: list[tuple[str, str]] = []
    for k, v in query:
        if k == key and not replaced:
            new_query.append((k, value))
            replaced = True
        else:
            new_query.append((k, v))
    if not replaced:
        new_query.append((key, value))
    return urlunparse(parsed._replace(query=urlencode(new_query)))


def inject_query(url: str, payload: str) -> str:
    """Sisipkan payload ke nilai parameter pertama pada query string."""
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    if not query:
        return url
    first_key = query[0][0]
    return set_query_param(url, first_key, payload)


def extract_forms(html: str, base_url: str) -> list[dict[str, Any]]:
    soup = get_soup(html, base_url)
    forms: list[dict[str, Any]] = []
    for form in soup.find_all("form"):
        action = form.get("action") or base_url
        method = (form.get("method") or "get").upper()
        inputs: list[dict[str, Any]] = []
        for field in form.find_all(["input", "textarea", "select"]):
            name = field.get("name")
            if not name:
                continue
            inputs.append(
                {
                    "name": name,
                    "type": (field.get("type") or field.name or "text").lower(),
                    "value": field.get("value") or "",
                }
            )
        forms.append(
            {
                "action": urljoin(base_url, action),
                "method": method,
                "inputs": inputs,
                "has_password": any(i["type"] == "password" for i in inputs),
                "has_csrf_hint": _has_csrf_hint(inputs, form),
            }
        )
    return forms


def _has_csrf_hint(inputs: Iterable[dict[str, Any]], form: Any) -> bool:
    names = " ".join(i["name"].lower() for i in inputs)
    hints = ("csrf", "token", "_token", "authenticity", "xsrf", "nonce", "requestverification")
    if any(h in names for h in hints):
        return True
    hidden = form.find("input", attrs={"type": "hidden"})
    return bool(hidden is not None and any(h in (hidden.get("name") or "").lower() for h in hints))


def security_header_map(headers: Any) -> dict[str, str]:
    h = header_list(headers)
    return {
        "strict-transport-security": h.get("strict-transport-security", ""),
        "content-security-policy": h.get("content-security-policy", ""),
        "x-frame-options": h.get("x-frame-options", ""),
        "x-content-type-options": h.get("x-content-type-options", ""),
        "referrer-policy": h.get("referrer-policy", ""),
        "permissions-policy": h.get("permissions-policy", ""),
        "cross-origin-opener-policy": h.get("cross-origin-opener-policy", ""),
    }


def json_details(details: dict[str, Any]) -> str:
    try:
        return json.dumps(details, ensure_ascii=False, default=str)
    except Exception:
        return "{}"


TECH_SIGNATURES = [
    ("WordPress", [r"wp-content", r"wp-includes", r"wordpress"]),
    ("Joomla", [r"/components/com_", r"joomla"]),
    ("Drupal", [r"sites/default/files", r"drupal"]),
    ("Laravel", [r"laravel_session", r"laravel"]),
    ("Django", [r"csrftoken", r"django"]),
    ("Flask", [r"flask"]),
    ("React", [r"react", r"__next_data__", r"_next/static"]),
    ("Vue.js", [r"vue\.js", r"vue\.min\.js"]),
    ("Angular", [r"ng-version", r"angular"]),
    ("Bootstrap", [r"bootstrap(?:\.min)?\.(?:css|js)"]),
    ("jQuery", [r"jquery(?:-\d|\.min)?\.js"]),
    ("PHP", [r"x-powered-by: php", r"\.php"]),
    ("ASP.NET", [r"x-aspnet", r"\.aspx"]),
    ("Cloudflare", [r"cloudflare", r"cf-ray"]),
    ("Nginx", [r"^nginx"]),
    ("Apache", [r"^apache"]),
]

TECH_RE = [(name, [re.compile(p, re.I) for p in pats]) for name, pats in TECH_SIGNATURES]


def detect_tech(headers: Any, html: str) -> list[str]:
    haystack = " ".join(
        [
            " ".join(f"{k}: {v}" for k, v in header_list(headers).items()),
            (html or "")[:200_000],
        ]
    )
    found: list[str] = []
    for name, patterns in TECH_RE:
        if any(p.search(haystack) for p in patterns):
            found.append(name)
    return found


def safe_request(ctx: Any, method: str, url: str, **kwargs: Any):
    """Bungkus request: kembalikan (response, error)."""
    try:
        return ctx.probe.request(method, url, **kwargs), None
    except Exception as exc:  # request gagal network / timeout
        return None, f"{type(exc).__name__}: {exc}"


def is_https(url: str) -> bool:
    return urlparse(url).scheme.lower() == "https"
