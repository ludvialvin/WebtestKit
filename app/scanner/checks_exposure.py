"""Pengecekan kategori exposure: file sensitif, direktori umum, panel admin."""

from __future__ import annotations

import re
from typing import Any

from .http_utils import safe_request, text_excerpt
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register

SENSITIVE_FILES = [
    ("/.env", "high", "Env", [r"[A-Z_]+=", r"APP_KEY=", r"DB_PASSWORD="]),
    ("/.git/HEAD", "high", "Git metadata", [r"ref:\s+refs/"]),
    ("/.git/config", "high", "Git config", [r"\[core\]", r"repositoryformatversion"]),
    ("/.svn/entries", "medium", "SVN metadata", [r"dir\b"]),
    ("/config.php.bak", "high", "Backup config PHP", [r"<\?php", r"password"]),
    ("/web.config", "medium", "IIS config", [r"<configuration", r"connectionString"]),
    ("/phpinfo.php", "medium", "PHP info", [r"PHP Version", r"phpinfo\(\)"]),
    ("/server-status", "medium", "Status server", [r"Apache Server Status", r"Server Version"]),
    ("/composer.json", "medium", "Composer manifest", [r"\"require\"", r"\"name\""]),
    ("/package.json", "low", "Manifest Node", [r"\"dependencies\"", r"\"name\""]),
    ("/backup.zip", "high", "Backup archive", None),
    ("/db.sql", "high", "Dump SQL", [r"CREATE TABLE", r"INSERT INTO"]),
    ("/.DS_Store", "low", "DS_Store", [r"Bud1"]),
    ("/id_rsa", "high", "Private key", [r"BEGIN (RSA |OPENSSH )?PRIVATE KEY"]),
    ("/.aws/credentials", "high", "AWS credentials", [r"aws_access_key_id", r"aws_secret_access_key"]),
]

DIRECTORIES = [
    "/admin",
    "/admin/",
    "/administrator/",
    "/wp-admin/",
    "/cpanel/",
    "/phpmyadmin/",
    "/backup/",
    "/uploads/",
    "/files/",
    "/.well-known/",
    "/api/",
    "/api/docs",
    "/swagger-ui.html",
    "/graphql",
]

ADMIN_HINTS = ("dashboard", "login", "admin", "console", "management", "phpmyadmin", "cpanel")


def _matches_signature(text: str, patterns: list[str] | None) -> bool:
    if not patterns:
        return False
    return any(re.search(p, text, re.I) for p in patterns)


@register(
    "sensitive_files",
    "File Sensitif Terbuka",
    "exposure",
    "Memeriksa keberadaan file konfigurasi, backup, dan metadata repositori yang umum terpapar.",
    weight=3,
)
def sensitive_files(ctx: CheckContext) -> CheckOutcome:
    checked = 0
    findings_count = 0
    hits: list[dict[str, Any]] = []
    paths = [(path, sev, label, sig) for path, sev, label, sig in SENSITIVE_FILES]
    for extra in ctx.config.get("extra_paths", [])[:40]:
        if not any(p[0] == extra for p in paths):
            paths.append((extra, "medium", "Path tambahan", None))

    for path, severity, label, signature in paths:
        url = ctx.base + path
        resp, err = safe_request(ctx, "GET", url)
        checked += 1
        if err or resp is None:
            continue
        if resp.status_code != 200:
            continue
        content_type = (resp.headers.get("Content-Type", "") or "").lower()
        body = (
            resp.text[:5000]
            if "text" in content_type or "json" in content_type or "xml" in content_type or not content_type
            else ""
        )
        if signature is not None:
            if not _matches_signature(body, signature):
                # tanpa signature yang cocok -> kemungkinan halaman kustom/SPA 200
                continue
        else:
            # tanpa signature: pastikan bukan HTML halaman utama
            if "html" in content_type or body.lstrip().lower().startswith(("<!doctype", "<html")):
                continue
        findings_count += 1
        hit = {
            "path": path,
            "label": label,
            "status": resp.status_code,
            "content_type": content_type,
            "length": len(resp.content or b""),
            "preview": text_excerpt(body.replace("\n", " "), 250),
        }
        hits.append(hit)
        ctx.finding(
            "exposed",
            severity,
            params={"path": path, "label": label, "status": resp.status_code, "length": hit["length"]},
            evidence=f"GET {url} -> HTTP {resp.status_code}, {hit['length']} bytes. Preview: {hit['preview']}",
            location=url,
            confidence="high",
        )

    details = {"checked": checked, "found": hits}
    if hits:
        return ctx.outcome("fail", 0, "check_summary.files_found", {"count": len(hits)}, details)
    return ctx.outcome("pass", 100, "check_summary.no_files", {"count": checked}, details)


@register(
    "directory_listing",
    "Directory Listing",
    "exposure",
    "Mendeteksi direktori umum yang menampilkan daftar isi (autoindex) atau halaman login panel.",
    weight=1.5,
)
def directory_listing(ctx: CheckContext) -> CheckOutcome:
    hits: list[dict[str, Any]] = []
    for path in DIRECTORIES:
        url = ctx.base + path
        resp, err = safe_request(ctx, "GET", url)
        if err or resp is None:
            continue
        if resp.status_code not in (200, 401, 403):
            continue
        body = resp.text[:20000]
        low = body.lower()
        # Directory listing khas Apache/nginx
        if "index of /" in low or "<title>directory listing" in low:
            hits.append({"path": path, "type": "listing", "status": resp.status_code})
            ctx.finding(
                "listing",
                "medium",
                params={"path": path, "url": url, "status": resp.status_code},
                evidence=f"GET {url} -> HTTP {resp.status_code}; page contains 'Index of'",
                location=url,
                confidence="high",
            )
        elif resp.status_code == 200 and any(h in low[:6000] for h in ADMIN_HINTS):
            # hanya informasikan; bukan finding berat
            hits.append({"path": path, "type": "panel", "status": resp.status_code})
        elif resp.status_code in (401, 403):
            hits.append({"path": path, "type": "restricted", "status": resp.status_code})

    listings = [h for h in hits if h["type"] == "listing"]
    panels = [h for h in hits if h["type"] == "panel"]
    details = {"hits": hits[:30]}
    if listings:
        return ctx.outcome("fail", 20, "check_summary.listings_found", {"count": len(listings)}, details)
    if panels:
        ctx.finding(
            "admin_panel",
            "info",
            params={"paths": ", ".join(h["path"] for h in panels[:10])},
            evidence="Path: " + ", ".join(h["path"] for h in panels[:10]),
            confidence="low",
        )
        return ctx.outcome("warn", 75, "check_summary.admin_paths", {"count": len(panels)}, details)
    return ctx.outcome("pass", 100, "check_summary.no_listings", {}, details)


@register(
    "sensitive_error_pages",
    "Error Page & Stack Trace",
    "exposure",
    "Memicu path acak untuk melihat apakah server membocorkan stack trace atau detail internal.",
    weight=1,
)
def sensitive_error_pages(ctx: CheckContext) -> CheckOutcome:
    from .http_utils import canary

    url = ctx.base + "/" + canary("pkit-404-")
    resp, err = safe_request(ctx, "GET", url)
    if err or resp is None:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": err}, {"error": err})
    body = resp.text[:30000]
    leaks: list[str] = []
    signatures = [
        ("Traceback (most recent call last)", "Python traceback"),
        ("You have an error in your SQL syntax", "MySQL error"),
        ("SQLSTATE[", "PDO/SQLSTATE error"),
        ("Exception in thread", "Java exception"),
        ("System.NullReferenceException", ".NET exception"),
        ("at System.", ".NET stack trace"),
        ("Fatal error:", "PHP fatal error"),
        ("Warning: Undefined", "PHP warning"),
        ("Stack trace:", "PHP stack trace"),
        ("Microsoft OLE DB Provider", "OLE DB error"),
    ]
    for needle, label in signatures:
        if needle.lower() in body.lower():
            leaks.append(label)
    details = {"probe_url": url, "status": resp.status_code, "leaks": leaks, "length": len(body)}
    if leaks:
        ctx.finding(
            "leak",
            "medium",
            params={"leaks": ", ".join(leaks)},
            evidence=f"GET {url} -> HTTP {resp.status_code}; signals: {', '.join(leaks)}",
            location=url,
            confidence="high",
        )
        return ctx.outcome("fail", 30, "check_summary.error_leaks", {"leaks": ", ".join(leaks)}, details)
    return ctx.outcome("pass", 100, "check_summary.generic_error", {"status": resp.status_code}, details)
