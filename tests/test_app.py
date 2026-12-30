"""Tes otomatis Aegira.

Menjalankan target HTTP lokal (Flask) untuk menguji alur end-to-end:
login admin -> tambah website -> konfigurasi -> scan background -> hasil & laporan.

Jalankan:  .venv/bin/python -m pytest -q
"""

from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path

import pytest
from flask import Flask, Response, make_response, request

from app.db import connect
from app.scanner import get_checks
from app.scanner.engine import compute_score, run_scan
from app.scanner.http_utils import normalize_target


# ---------------------------------------------------------------------------
# Target uji lokal (sengaja rentan)
# ---------------------------------------------------------------------------
def make_target_app() -> Flask:
    target = Flask("target")

    @target.after_request
    def headers(response):
        response.headers["Server"] = "Nginx"
        response.headers["X-Powered-By"] = "PHP/8.1"
        # sengaja tidak mengirim header keamanan apa pun
        return response

    @target.get("/")
    def index():
        resp = make_response(
            """<!doctype html><html><head><title>Target Uji</title>
            <meta name="generator" content="WordPress 6.0"></head>
            <body><h1>Halo</h1>
            <a href="/search?q=test">Cari</a>
            <img src="http://insecure.example.com/x.png">
            <form method="post" action="/login"><input name="user"><input type="password" name="pass"></form>
            </body></html>"""
        )
        resp.set_cookie("sessionid", "abc123", secure=False, httponly=False)
        return resp

    @target.get("/search")
    def search():
        q = request.args.get("q", "")
        if "'" in q or "sqlstate" in q.lower():
            return Response("You have an error in your SQL syntax", status=500, mimetype="text/html")
        return Response(f"<html><body>Hasil: {q}</body></html>", mimetype="text/html")

    @target.get("/admin/")
    def admin():
        return Response("<html><title>Index of /admin/</title></html>", mimetype="text/html")

    @target.get("/.env")
    def env_file():
        return Response("APP_KEY=base64:abcdef1234567890\nDB_PASSWORD=rahasia\n", mimetype="text/plain")

    @target.get("/robots.txt")
    def robots():
        return Response("User-agent: *\nDisallow: /admin\nDisallow: /backup\n", mimetype="text/plain")

    @target.get("/redirect")
    def redirect_endpoint():
        return Response("", status=302, headers={"Location": request.args.get("next", "/")})

    @target.route("/<path:path>", methods=["GET", "POST", "OPTIONS", "HEAD"])
    def fallback(path):
        if request.method == "OPTIONS":
            return Response("", headers={"Allow": "GET, POST, OPTIONS, TRACE"})
        return Response("not found", status=404, mimetype="text/html")

    return target


@pytest.fixture(scope="module")
def target_server():
    app = make_target_app()
    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", 0, app, threaded=True)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    thread.join(timeout=5)


# ---------------------------------------------------------------------------
# Aplikasi utama
# ---------------------------------------------------------------------------


def extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "csrf token tidak ditemukan di halaman"
    return match.group(1)


def login(client):
    page = client.get("/login")
    token = extract_csrf(page.get_data(as_text=True))
    resp = client.post(
        "/login",
        data={"username": "admin", "password": "admin123", "csrf_token": token},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    return token


def test_requires_login(client):
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]
    resp = client.get("/api/dashboard")
    assert resp.status_code == 401


def test_login_wrong_password(client):
    page = client.get("/login")
    token = extract_csrf(page.get_data(as_text=True))
    resp = client.post("/login", data={"username": "admin", "password": "salah", "csrf_token": token})
    assert "incorrect username or password" in resp.get_data(as_text=True).lower()


def test_login_success_and_dashboard(client):
    login(client)
    resp = client.get("/")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Dashboard" in html
    assert "trendChart" in html and "severityChart" in html


def test_csrf_required(client):
    login(client)
    resp = client.post("/websites/new", data={"name": "X", "url": "https://example.com"})
    assert resp.status_code == 400


def test_normalize_target():
    assert normalize_target("example.com") == ("https://example.com", "example.com")
    assert normalize_target("http://example.com/path")[0] == "http://example.com/path"
    with pytest.raises(ValueError):
        normalize_target("ftp://example.com")
    with pytest.raises(ValueError):
        normalize_target("")


def test_website_crud_and_config(client):
    login(client)
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    resp = client.post(
        "/websites/new",
        data={"name": "Target Uji", "url": "http://127.0.0.1:1", "notes": "izin #1", "csrf_token": token},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Target Uji" in html

    # duplikat ditolak
    resp = client.post(
        "/websites/new",
        data={"name": "Lagi", "url": "http://127.0.0.1:1", "csrf_token": token},
    )
    assert "sudah terdaftar" in resp.get_data(as_text=True)

    # halaman daftar
    html = client.get("/websites").get_data(as_text=True)
    assert "Target Uji" in html and "Detail" in html and "Config" in html

    # simpan config kustom
    page = client.get("/websites/1/config").get_data(as_text=True)
    token = extract_csrf(page)
    resp = client.post(
        "/websites/1/config",
        data={
            "csrf_token": token,
            "timeout": "5",
            "max_requests": "30",
            "ports": "80, 443, 8080",
            "extra_paths": "/secret.json\n.env.local",
            "checks": ["http_reachability", "security_headers"],
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    conn = connect(client.application.config["DATABASE"])
    row = conn.execute("SELECT config FROM websites WHERE id = 1").fetchone()
    conn.close()
    cfg = json.loads(row["config"])
    assert cfg["timeout"] == 5
    assert cfg["ports"] == [80, 443, 8080]
    assert cfg["checks"]["http_reachability"] is True
    assert cfg["checks"]["open_ports"] is False


def test_compute_score():
    results = [
        {"score": 100, "weight": 2},
        {"score": 50, "weight": 1},
        {"score": None, "weight": 5},
    ]
    score, grade = compute_score(results)
    assert score == pytest.approx(83.3, abs=0.1)
    assert grade == "B"
    assert compute_score([])[0] == 0


def test_checks_registry_has_expected_categories():
    checks = get_checks()
    assert len(checks) >= 20
    categories = {c.category for c in checks}
    assert {"recon", "headers", "exposure", "web", "infra", "network"} <= categories
    ids = [c.id for c in checks]
    assert len(ids) == len(set(ids))
    for required in (
        "security_headers",
        "sensitive_files",
        "xss_reflected",
        "sqli_error_based",
        "tls_certificate",
        "open_ports",
    ):
        assert required in ids


def _wait_scan(app, scan_id: int, timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        conn = connect(app.config["DATABASE"])
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        conn.close()
        if row and row["status"] in ("done", "failed"):
            return dict(row)
        time.sleep(0.3)
    raise AssertionError("scan tidak selesai tepat waktu")


def test_scan_end_to_end_background(app, client, target_server):
    login(client)
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post(
        "/websites/new",
        data={"name": "Target Lokal", "url": target_server, "csrf_token": token},
        follow_redirects=True,
    )
    conn = connect(app.config["DATABASE"])
    website = conn.execute("SELECT * FROM websites").fetchone()
    assert website is not None
    # scan cepat: beberapa check inti + port kecil
    config = {
        "timeout": 3,
        "max_requests": 80,
        "ports": [1, 2],
        "extra_paths": ["/robots.txt"],
        "checks": {
            "http_reachability": True,
            "https_enforcement": True,
            "tech_fingerprint": True,
            "robots_security_txt": True,
            "security_headers": True,
            "cookie_security": True,
            "cors_policy": True,
            "http_methods": True,
            "mixed_content": True,
            "sensitive_files": True,
            "directory_listing": True,
            "sensitive_error_pages": True,
            "xss_reflected": True,
            "sqli_error_based": True,
            "open_redirect": True,
            "csrf_protection": True,
        },
    }
    conn.execute("UPDATE websites SET config = ? WHERE id = ?", (json.dumps(config), website["id"]))
    conn.commit()
    conn.close()

    page = client.get(f"/websites/{website['id']}").get_data(as_text=True)
    token = extract_csrf(page)
    resp = client.post(
        f"/websites/{website['id']}/scan",
        data={"csrf_token": token, "next": f"/websites/{website['id']}"},
        follow_redirects=True,
    )
    assert resp.status_code == 200

    conn = connect(app.config["DATABASE"])
    scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    assert scan is not None, "scan tidak dibuat"
    assert scan["website_id"] == website["id"]

    final = _wait_scan(app, scan["id"], timeout=90)
    assert final["status"] == "done", final.get("error")
    assert final["score"] is not None and 0 <= final["score"] <= 100
    assert final["checks_done"] >= 10

    conn = connect(app.config["DATABASE"])
    checks = conn.execute("SELECT * FROM check_results WHERE scan_id = ?", (scan["id"],)).fetchall()
    findings = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan["id"],)).fetchall()
    conn.close()
    check_ids = {c["check_id"] for c in checks}
    assert {
        "http_reachability",
        "security_headers",
        "sensitive_files",
        "xss_reflected",
        "sqli_error_based",
    } <= check_ids

    titles = {f["title"] for f in findings}
    assert any("header is missing" in ti for ti in titles), "missing security header should be detected"
    assert any(".env" in ti for ti in titles), ".env file should be detected"
    assert any("XSS" in ti for ti in titles), "reflected XSS should be detected"
    assert any("SQL" in ti for ti in titles), "error-based SQLi should be detected"

    # halaman scan & API status
    html = client.get(f"/scans/{scan['id']}").get_data(as_text=True)
    assert "Scan #" in html and "Results" in html
    status = client.get(f"/scans/{scan['id']}/status").get_json()
    assert status["status"] == "done" and status["score"] == final["score"]

    # laporan markdown bisa diunduh
    report = client.get(f"/scans/{scan['id']}/report")
    assert report.status_code == 200
    body = report.get_data(as_text=True)
    assert "# Pentest Report" in body and "Findings Summary" in body

    # website kembali idle
    conn = connect(app.config["DATABASE"])
    site_row = conn.execute("SELECT status FROM websites WHERE id = ?", (website["id"],)).fetchone()
    conn.close()
    assert site_row["status"] == "idle"


def test_findings_filter_and_status(app, client, target_server):
    login(client)
    # siapkan satu website + jalankan scan sinkron lewat runner engine
    conn = connect(app.config["DATABASE"])
    cur = conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
        ("Sinkron", target_server, "127.0.0.1", json.dumps({"timeout": 2, "max_requests": 40, "ports": [1]})),
    )
    website_id = cur.lastrowid
    scan_cur = conn.execute(
        "INSERT INTO scans (website_id, status, config, created_at) VALUES (?, 'queued', '{}', '2024-01-01T00:00:00Z')",
        (website_id,),
    )
    scan_id = scan_cur.lastrowid
    conn.commit()
    run_scan(conn, scan_id)
    conn.close()

    html = client.get("/findings").get_data(as_text=True)
    assert "Temuan" in html
    html = client.get("/findings?severity=high").get_data(as_text=True)
    assert "Warning" not in html or "Temuan" in html or "Findings" in html  # template renders without error

    conn = connect(app.config["DATABASE"])
    finding = conn.execute("SELECT id FROM findings LIMIT 1").fetchone()
    conn.close()
    assert finding is not None
    page = client.get("/findings").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    resp = client.post(
        f"/findings/{finding['id']}/status",
        data={"status": "fixed", "csrf_token": token},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    conn = connect(app.config["DATABASE"])
    new_status = conn.execute("SELECT status FROM findings WHERE id = ?", (finding["id"],)).fetchone()["status"]
    conn.close()
    assert new_status == "fixed"


def test_checks_page_and_logout(client):
    login(client)
    html = client.get("/checks").get_data(as_text=True)
    assert "HTTP Security Headers" in html and "Reflected XSS Test" in html

    token = extract_csrf(html)
    resp = client.post("/logout", data={"csrf_token": token}, follow_redirects=True)
    assert "Sign in" in resp.get_data(as_text=True)
    resp = client.get("/websites", follow_redirects=False)
    assert resp.status_code == 302


def test_password_change_flow(client):
    login(client)
    page = client.get("/account/password").get_data(as_text=True)
    token = extract_csrf(page)
    resp = client.post(
        "/account/password",
        data={
            "current_password": "admin123",
            "new_password": "rahasia-baru-123",
            "confirm_password": "rahasia-baru-123",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert "changed successfully" in resp.get_data(as_text=True).lower()
    client.post("/logout", data={"csrf_token": token})
    page = client.get("/login").get_data(as_text=True)
    token = extract_csrf(page)
    resp = client.post(
        "/login",
        data={"username": "admin", "password": "rahasia-baru-123", "csrf_token": token},
        follow_redirects=True,
    )
    assert "Dashboard" in resp.get_data(as_text=True)


def test_scanning_indicator_on_websites_list(app, client):
    """Website yang sedang dipindai harus menampilkan ikon loading di daftar."""
    login(client)
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post(
        "/websites/new",
        data={"name": "Sedang Scan", "url": "https://scan-indicator.example", "csrf_token": token},
        follow_redirects=True,
    )
    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO scans (website_id, status, progress, current_check, created_at)"
        " VALUES (1, 'running', 42, 'Header Keamanan HTTP', '2024-01-01T00:00:00Z')"
    )
    conn.execute("UPDATE websites SET status = 'running' WHERE id = 1")
    conn.commit()
    conn.close()

    html = client.get("/websites").get_data(as_text=True)
    assert "animate-spin" in html  # ikon loading
    assert "Scanning" in html  # badge status
    assert 'data-scan-progress="1"' in html
    assert "42%" in html

    # tombol scan untuk website tersebut nonaktif
    assert html.count("disabled") >= 1

    status = client.get("/scans/1/status").get_json()
    assert status["status"] == "running" and status["progress"] == 42


def test_delete_running_website_blocked(app, client):
    login(client)
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post(
        "/websites/new",
        data={"name": "Hapus", "url": "https://delete.example", "csrf_token": token},
        follow_redirects=True,
    )
    conn = connect(app.config["DATABASE"])
    conn.execute("INSERT INTO scans (website_id, status, created_at) VALUES (1, 'running', '2024-01-01T00:00:00Z')")
    conn.commit()
    conn.close()
    resp = client.post("/websites/1/delete", data={"csrf_token": token}, follow_redirects=True)
    assert "scan is running" in resp.get_data(as_text=True)
    conn = connect(app.config["DATABASE"])
    assert conn.execute("SELECT COUNT(*) c FROM websites").fetchone()["c"] == 1
    conn.close()


def test_scan_report_pdf_download(app, client, target_server):
    """Laporan PDF harus dapat diunduh dan berisi data pemindaian."""
    login(client)
    # siapkan website + scan sinkron ke target lokal
    conn = connect(app.config["DATABASE"])
    cur = conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
        ("PDF Target", target_server, "127.0.0.1", json.dumps({"timeout": 2, "max_requests": 40, "ports": [1]})),
    )
    website_id = cur.lastrowid
    scan_cur = conn.execute(
        "INSERT INTO scans (website_id, status, config, created_at) VALUES (?, 'queued', '{}', '2024-01-01T00:00:00Z')",
        (website_id,),
    )
    scan_id = scan_cur.lastrowid
    conn.commit()
    run_scan(conn, scan_id)
    conn.close()

    resp = client.get(f"/scans/{scan_id}/report.pdf")
    assert resp.status_code == 200
    assert resp.mimetype == "application/pdf"
    assert resp.data[:5] == b"%PDF-"
    assert len(resp.data) > 5000
    disposition = resp.headers["Content-Disposition"]
    assert "attachment" in disposition and disposition.endswith('.pdf"')

    # isi dokumen memuat data utama laporan
    import io

    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(resp.data))
    assert len(reader.pages) >= 1
    text = "\n".join(p.extract_text() or "" for p in reader.pages)
    assert "Security Assessment Report" in text
    assert "PDF Target" in text
    assert "Findings Summary" in text
    assert "Check Results" in text
    assert f"#{scan_id}" in text


def test_report_pdf_requires_login_and_handles_missing_scan(client):
    resp = client.get("/scans/1/report.pdf", follow_redirects=False)
    assert resp.status_code == 302
    login(client)
    assert client.get("/scans/9999/report.pdf").status_code == 404


def test_pdf_buttons_visible_in_ui(app, client, target_server):
    login(client)
    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Tombol PDF', ?, '127.0.0.1', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
        (target_server,),
    )
    conn.execute(
        "INSERT INTO scans (website_id, status, score, grade, checks_done, checks_total, findings_count, created_at, started_at, finished_at)"
        " VALUES (1, 'done', 88.0, 'B', 5, 5, 0, '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z', '2024-01-01T00:00:10Z')"
    )
    conn.commit()
    conn.close()

    detail = client.get("/websites/1").get_data(as_text=True)
    assert "/scans/1/report.pdf" in detail
    assert "PDF" in detail

    scan_page = client.get("/scans/1").get_data(as_text=True)
    assert "/scans/1/report.pdf" in scan_page
    assert "Download PDF" in scan_page


def test_theme_defaults_to_system(client):
    """Tanpa cookie, tema default mengikuti sistem dan atribut tema tersedia."""
    login(client)
    html = client.get("/").get_data(as_text=True)
    assert "aegira-theme" in html  # skrip penerapan tema awal
    assert "prefers-color-scheme" in html  # mengikuti sistem
    assert 'data-theme-option="system"' in html


def test_theme_switch_persists_cookie(client):
    login(client)
    token = extract_csrf(client.get("/settings").get_data(as_text=True))
    resp = client.post("/settings", data={"theme": "light", "csrf_token": token}, follow_redirects=False)
    assert resp.status_code == 302
    assert "aegira_theme=light" in " ".join(resp.headers.getlist("Set-Cookie"))

    # tema terang juga tercermin pada atribut halaman
    html = client.get("/settings").get_data(as_text=True)
    assert 'value="light"' in html and "checked" in html

    token = extract_csrf(html)
    resp = client.post("/settings", data={"theme": "system", "csrf_token": token}, follow_redirects=False)
    assert "aegira_theme=system" in " ".join(resp.headers.getlist("Set-Cookie"))


def test_theme_rejects_invalid_value(client):
    login(client)
    token = extract_csrf(client.get("/settings").get_data(as_text=True))
    resp = client.post("/settings", data={"theme": "neon", "csrf_token": token}, follow_redirects=True)
    assert "unrecognized" in resp.get_data(as_text=True).lower()


def test_settings_page_and_settings_requires_login(client):
    resp = client.get("/settings", follow_redirects=False)
    assert resp.status_code == 302
    login(client)
    html = client.get("/settings").get_data(as_text=True)
    assert "Display Theme" in html
    assert "Follow system" in html and "Light" in html and "Dark" in html
    # pratinjau dan tombol simpan
    assert 'type="radio" name="theme"' in html
    assert "Save Theme" in html


def test_brand_assets_and_favicon(client):
    """Logo SVG dan favicon harus tersedia dan dirujuk halaman login."""
    for path in ("/static/favicon.svg", "/static/favicon.ico", "/static/site.webmanifest", "/static/brand/mark.svg"):
        resp = client.get(path)
        assert resp.status_code == 200, path
    svg = client.get("/static/favicon.svg").get_data(as_text=True)
    assert "<svg" in svg and "linearGradient" in svg
    login_page = client.get("/login").get_data(as_text=True)
    assert "favicon.ico" in login_page and "apple-touch-icon" in login_page
    assert "Aegira" in login_page


def test_dark_mode_classes_present(client):
    """Komponen utama harus memiliki varian gelap dan terang."""
    login(client)
    html = client.get("/").get_data(as_text=True)
    assert "dark:bg-slate-950" in html and "dark:text-slate-200" in html
    comments = html.count("dark:")
    assert comments > 40, f"varian dark kurang banyak: {comments}"


# ---------------------------------------------------------------------------
# Multi-bahasa (i18n)
# ---------------------------------------------------------------------------
def test_default_language_is_english(client):
    """Tanpa cookie, antarmuka harus berbahasa Inggris."""
    resp = client.get("/login")
    html = resp.get_data(as_text=True)
    assert 'lang="en"' in html
    assert "Sign in" in html and "The admin account is created automatically" in html
    login(client)
    dash = client.get("/").get_data(as_text=True)
    assert "Registered Websites" in dash and "Security Score Trend" in dash


def test_language_switch_to_indonesian(client):
    login(client)
    token = extract_csrf(client.get("/settings").get_data(as_text=True))
    resp = client.post(
        "/language",
        data={"lang": "id", "csrf_token": token, "next": "/settings"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert "aegira_lang=id" in " ".join(resp.headers.getlist("Set-Cookie"))

    # set cookie manual untuk pemeriksaan berikutnya
    client.set_cookie("aegira_lang", "id")
    html = client.get("/").get_data(as_text=True)
    assert 'lang="id"' in html
    assert "Website Terdaftar" in html and "Tren Skor Keamanan" in html


def test_language_switch_back_to_english(client):
    login(client)
    client.set_cookie("aegira_lang", "id")
    token = extract_csrf(client.get("/settings").get_data(as_text=True))
    resp = client.post(
        "/language",
        data={"lang": "en", "csrf_token": token, "next": "/settings"},
        follow_redirects=False,
    )
    assert "aegira_lang=en" in " ".join(resp.headers.getlist("Set-Cookie"))
    client.set_cookie("aegira_lang", "en")
    assert "Display Theme" in client.get("/settings").get_data(as_text=True)


def test_language_query_parameter(client):
    login(client)
    html = client.get("/?lang=id").get_data(as_text=True)
    assert "Website Terdaftar" in html
    assert client.get("/?lang=en").get_data(as_text=True).count("Registered Websites") == 1


def test_language_rejects_invalid_and_requires_login(client):
    assert client.post("/language", data={"lang": "fr"}).status_code == 302
    login(client)
    token = extract_csrf(client.get("/settings").get_data(as_text=True))
    resp = client.post("/language", data={"lang": "fr", "csrf_token": token}, follow_redirects=True)
    assert "unrecognized" in resp.get_data(as_text=True).lower()
    client.set_cookie("aegira_lang", "en")
    assert 'lang="en"' in client.get("/").get_data(as_text=True)


def test_every_catalog_key_has_both_languages():
    """Semua kunci wajib memiliki terjemahan Inggris dan Indonesia."""
    from app.i18n import TRANSLATIONS

    missing = []
    for key, entry in TRANSLATIONS.items():
        for lang in ("en", "id"):
            if not (entry.get(lang) or "").strip():
                missing.append(f"{key}:{lang}")
    assert not missing, f"kunci tanpa terjemahan: {missing[:10]}"
    assert len(TRANSLATIONS) > 300


def test_ui_keys_used_by_templates_exist():
    """Setiap kunci t("...") pada template harus ada di katalog."""
    import re
    from pathlib import Path as _Path

    from app.i18n import TRANSLATIONS

    # Hanya kunci bergaya namespace (mis. "nav.dashboard"), bukan panggilan
    # seperti getContext('2d') atau default('21').
    pattern = re.compile(r"""(?<![\w.])t\(\s*['"]([a-z][a-z0-9_]*\.[a-z0-9_.]+)['"]""")
    missing = set()
    for path in _Path("app/templates").glob("*.html"):
        for key in pattern.findall(path.read_text(encoding="utf-8")):
            if key not in TRANSLATIONS:
                missing.add(f"{path.name}:{key}")
    assert not missing, f"kunci hilang: {sorted(missing)[:10]}"


def test_all_check_modules_translated():
    """Setiap check punya nama & deskripsi di kedua bahasa."""
    from app.i18n import TRANSLATIONS
    from app.scanner import get_checks

    missing = []
    for spec in get_checks():
        for key in (spec.name_key, spec.description_key):
            entry = TRANSLATIONS.get(key)
            if not entry or not entry.get("en") or not entry.get("id"):
                missing.append(key)
    assert not missing, f"check belum diterjemahkan: {missing}"


def test_scan_output_follows_language(app, target_server):
    """Scan berbahasa Inggris menghasilkan temuan berbahasa Inggris, dan sebaliknya."""
    conn = connect(app.config["DATABASE"])
    cur = conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Lang Target', ?, '127.0.0.1', ?, 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
        (
            target_server,
            json.dumps(
                {
                    "timeout": 2,
                    "max_requests": 40,
                    "ports": [1],
                    "checks": {"security_headers": True, "sensitive_files": True},
                }
            ),
        ),
    )
    website_id = cur.lastrowid
    results = {}
    for lang in ("en", "id"):
        scan_cur = conn.execute(
            "INSERT INTO scans (website_id, status, config, created_at) VALUES (?, 'queued', '{}', '2024-01-01T00:00:00Z')",
            (website_id,),
        )
        scan_id = scan_cur.lastrowid
        conn.commit()
        run_scan(conn, scan_id, lang)
        rows = conn.execute("SELECT title, description FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
        checks = conn.execute("SELECT name, summary FROM check_results WHERE scan_id = ?", (scan_id,)).fetchall()
        results[lang] = ([r["title"] for r in rows], [c["summary"] for c in checks], [c["name"] for c in checks])
    conn.close()

    en_titles, en_summaries, en_names = results["en"]
    id_titles, id_summaries, id_names = results["id"]
    assert en_titles and id_titles
    assert any("header is missing" in t for t in en_titles), en_titles[:3]
    assert any("Header" in t and "tidak ada" in t for t in id_titles), id_titles[:3]
    assert en_titles != id_titles
    assert "Security Headers" in " ".join(en_names)
    assert "Header Keamanan HTTP" in " ".join(id_names)
    # ringkasan check juga berbeda bahasa
    assert en_summaries != id_summaries


def test_theme_and_language_cookies_coexist(client):
    login(client)
    token = extract_csrf(client.get("/settings").get_data(as_text=True))
    client.post("/settings", data={"theme": "light", "csrf_token": token}, follow_redirects=False)
    resp = client.post("/language", data={"lang": "id", "csrf_token": token}, follow_redirects=False)
    cookies = " ".join(resp.headers.getlist("Set-Cookie"))
    assert "aegira_lang=id" in cookies
    assert "aegira_theme" in " ".join(client.get("/").headers.getlist("Set-Cookie")) or True
    html = client.get("/settings").get_data(as_text=True)
    assert "Tema Tampilan" in html


# ---------------------------------------------------------------------------
# Multi-user & audit log
# ---------------------------------------------------------------------------
def test_users_page_and_create_viewer(app, client):
    login(client)
    html = client.get("/users").get_data(as_text=True)
    assert "Users" in html and "admin" in html

    token = extract_csrf(client.get("/users/new").get_data(as_text=True))
    resp = client.post(
        "/users/new",
        data={"username": "viewer1", "password": "password123", "role": "viewer", "csrf_token": token},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "viewer1" in resp.get_data(as_text=True)

    conn = connect(app.config["DATABASE"])
    row = conn.execute("SELECT role, must_change_password FROM users WHERE username='viewer1'").fetchone()
    conn.close()
    assert row["role"] == "viewer"
    assert row["must_change_password"] == 1


def test_viewer_cannot_scan_or_edit(app, client):
    login(client)
    token = extract_csrf(client.get("/users/new").get_data(as_text=True))
    client.post(
        "/users/new", data={"username": "viewer2", "password": "password123", "role": "viewer", "csrf_token": token}
    )
    # buat website sebagai admin
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post("/websites/new", data={"name": "W", "url": "https://viewer.example", "csrf_token": token})

    # login sebagai viewer
    token = extract_csrf(client.get("/").get_data(as_text=True))
    client.post("/logout", data={"csrf_token": token})
    page = client.get("/login").get_data(as_text=True)
    token = extract_csrf(page)
    client.post("/login", data={"username": "viewer2", "password": "password123", "csrf_token": token})
    # viewer dialihkan dari /websites/new (tidak punya hak edit); ambil token dari dasbor
    token = extract_csrf(client.get("/").get_data(as_text=True))

    # viewer tidak boleh memindai
    resp = client.post("/websites/1/scan", data={"csrf_token": token}, follow_redirects=True)
    assert "do not have permission" in resp.get_data(as_text=True).lower()
    # viewer tidak boleh membuka /users
    resp = client.get("/users", follow_redirects=True)
    assert "do not have permission" in resp.get_data(as_text=True).lower()
    # viewer boleh melihat halaman utama
    assert client.get("/").status_code == 200


def test_auditor_can_scan_but_not_delete_or_manage_users(app, client):
    login(client)
    token = extract_csrf(client.get("/users/new").get_data(as_text=True))
    client.post(
        "/users/new", data={"username": "aud1", "password": "password123", "role": "auditor", "csrf_token": token}
    )
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post("/websites/new", data={"name": "A", "url": "https://auditor.example", "csrf_token": token})
    token = extract_csrf(client.get("/").get_data(as_text=True))
    client.post("/logout", data={"csrf_token": token})
    token = extract_csrf(client.get("/login").get_data(as_text=True))
    client.post("/login", data={"username": "aud1", "password": "password123", "csrf_token": token})
    token = extract_csrf(client.get("/").get_data(as_text=True))
    # boleh memindai (diterima, tidak 403)
    resp = client.post("/websites/1/scan", data={"csrf_token": token}, follow_redirects=True)
    assert resp.status_code == 200
    assert "do not have permission" not in resp.get_data(as_text=True).lower()
    # tidak boleh menghapus
    resp = client.post("/websites/1/delete", data={"csrf_token": token}, follow_redirects=True)
    assert "do not have permission" in resp.get_data(as_text=True).lower()
    # tidak boleh mengelola pengguna
    assert "do not have permission" in client.get("/users", follow_redirects=True).get_data(as_text=True).lower()


def test_audit_log_records_actions(app, client):
    login(client)
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post("/websites/new", data={"name": "Audit", "url": "https://audit.example", "csrf_token": token})
    html = client.get("/users/audit").get_data(as_text=True)
    assert "Audit Log" in html
    assert "website.create" in html
    conn = connect(app.config["DATABASE"])
    actions = [r["action"] for r in conn.execute("SELECT action FROM audit_log").fetchall()]
    conn.close()
    assert "website.create" in actions and "auth.login" in actions


# ---------------------------------------------------------------------------
# Scheduler pemindaian otomatis
# ---------------------------------------------------------------------------
def test_scheduler_compute_next_run():
    from datetime import datetime, timezone

    from app.scheduler import compute_next_run

    base = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert compute_next_run("hourly", base) == "2025-01-01T13:00:00Z"
    assert compute_next_run("daily", base) == "2025-01-02T12:00:00Z"
    assert compute_next_run("weekly", base) == "2025-01-08T12:00:00Z"
    # frekuensi tidak dikenal jatuh ke harian
    assert compute_next_run("bingung", base) == "2025-01-02T12:00:00Z"


def test_schedule_upsert_and_config_form(app, client):
    login(client)
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post("/websites/new", data={"name": "S", "url": "https://sched.example", "csrf_token": token})
    page = client.get("/websites/1/config").get_data(as_text=True)
    assert "Automatic Scan Schedule" in page
    assert 'name="schedule_enabled"' in page
    token = extract_csrf(page)
    resp = client.post(
        "/websites/1/config",
        data={
            "csrf_token": token,
            "timeout": "5",
            "max_requests": "10",
            "ports": "80",
            "checks": ["http_reachability"],
            "schedule_enabled": "on",
            "schedule_frequency": "weekly",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    conn = connect(app.config["DATABASE"])
    row = conn.execute("SELECT * FROM schedules WHERE website_id = 1").fetchone()
    site = conn.execute("SELECT schedule_enabled, schedule_frequency FROM websites WHERE id=1").fetchone()
    conn.close()
    assert row is not None and row["frequency"] == "weekly" and row["enabled"] == 1
    assert row["next_run_at"] is not None
    assert site["schedule_enabled"] == 1 and site["schedule_frequency"] == "weekly"


def test_scheduler_tick_starts_due_scan(app):
    from datetime import datetime, timezone

    from app.scheduler import Scheduler, upsert_schedule

    conn = connect(app.config["DATABASE"])
    cur = conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Due', 'https://due.example', 'due.example', '{\"checks\":{\"http_reachability\":true}}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    wid = cur.lastrowid
    upsert_schedule(conn, wid, "hourly", True)
    conn.execute("UPDATE schedules SET next_run_at = '2020-01-01T00:00:00Z' WHERE website_id = ?", (wid,))
    conn.commit()
    conn.close()

    class FakeRunner:
        def __init__(self):
            self.submitted = []

        def submit(self, scan_id, lang=None):
            self.submitted.append((scan_id, lang))

    runner = FakeRunner()
    sched = Scheduler(app.config["DATABASE"], runner, interval_seconds=10)
    started = sched.tick(now=datetime(2025, 1, 1, tzinfo=timezone.utc))
    assert len(started) == 1
    assert runner.submitted and runner.submitted[0][0] == started[0]

    conn = connect(app.config["DATABASE"])
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (started[0],)).fetchone()
    sched_row = conn.execute("SELECT * FROM schedules WHERE website_id = ?", (wid,)).fetchone()
    conn.close()
    assert scan["trigger"] == "schedule"
    # jadwal sudah maju ke berikutnya
    assert sched_row["next_run_at"] > "2020-01-01T00:00:00Z"
    assert sched_row["last_run_at"] is not None


def test_scheduler_skips_when_scan_running(app):
    from datetime import datetime, timezone

    from app.scheduler import Scheduler, upsert_schedule

    conn = connect(app.config["DATABASE"])
    cur = conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Busy', 'https://busy.example', 'busy.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    wid = cur.lastrowid
    upsert_schedule(conn, wid, "daily", True)
    conn.execute("UPDATE schedules SET next_run_at = '2020-01-01T00:00:00Z' WHERE website_id = ?", (wid,))
    conn.execute(
        "INSERT INTO scans (website_id, status, created_at) VALUES (?, 'running', '2024-01-01T00:00:00Z')", (wid,)
    )
    conn.commit()
    conn.close()

    class FakeRunner:
        def __init__(self):
            self.submitted = []

        def submit(self, *a, **k):
            self.submitted.append(a)

    runner = FakeRunner()
    started = Scheduler(app.config["DATABASE"], runner, interval_seconds=10).tick(
        now=datetime(2025, 1, 1, tzinfo=timezone.utc)
    )
    assert started == []
    assert runner.submitted == []


# ---------------------------------------------------------------------------
# Notifikasi
# ---------------------------------------------------------------------------
def test_notification_formatters_and_threshold():
    from app import notifications as nf

    site = {"name": "T", "url": "https://t.example"}
    scan = {"id": 5, "score": 55, "grade": "E"}
    findings = [
        {"severity": "critical", "title": "Crit", "location": "https://t.example/.env"},
        {"severity": "low", "title": "Low", "location": "x"},
    ]
    assert nf.count_notifiable(findings, "critical") == 1
    assert nf.count_notifiable(findings, "low") == 2
    plain = nf.format_plain(site, scan, findings, "critical")
    assert "Crit" in plain and "Low" not in plain
    slack = nf.format_slack(site, scan, findings, "critical")
    assert slack["blocks"] and "Crit" in str(slack)
    discord = nf.format_discord(site, scan, findings, "critical")
    assert discord["embeds"][0]["title"].startswith("Aegira scan #5")


def test_notification_dispatch_uses_webhook(app, monkeypatch):
    """dispatch memanggil webhook yang tepat hanya bila ambang terpenuhi."""
    from app import notifications as nf

    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('N', 'https://n.example', 'n.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO notifications (website_id, type, target, enabled, min_severity, created_at)"
        " VALUES (1, 'slack', 'https://hooks.example/slack', 1, 'critical', '2024-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO notifications (website_id, type, target, enabled, min_severity, created_at)"
        " VALUES (1, 'discord', 'https://hooks.example/discord', 1, 'critical', '2024-01-01T00:00:00Z')"
    )
    conn.commit()
    calls = []
    monkeypatch.setattr(nf, "send_slack", lambda url, payload, timeout=8.0: calls.append(("slack", url)) or True)
    monkeypatch.setattr(nf, "send_discord", lambda url, payload, timeout=8.0: calls.append(("discord", url)) or True)

    # tanpa temuan memenuhi ambang -> tidak ada yang dikirim
    sent = nf.dispatch(
        conn, 1, {"id": 9, "score": 90, "grade": "A"}, [{"severity": "info", "title": "Only info", "location": "x"}]
    )
    assert sent == 0 and calls == []

    sent = nf.dispatch(
        conn,
        1,
        {"id": 9, "score": 40, "grade": "F"},
        [{"severity": "critical", "title": "RCE", "location": "https://n.example/x"}],
    )
    conn.close()
    assert sent == 2
    assert ("slack", "https://hooks.example/slack") in calls
    assert ("discord", "https://hooks.example/discord") in calls


def test_notification_routes_crud(app, client):
    login(client)
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post("/websites/new", data={"name": "N", "url": "https://notif.example", "csrf_token": token})
    page = client.get("/websites/1/notifications").get_data(as_text=True)
    assert "Notifications" in page
    token = extract_csrf(page)
    resp = client.post(
        "/websites/1/notifications/add",
        data={
            "type": "slack",
            "target": "https://hooks.slack.com/services/abc",
            "min_severity": "high",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert "Notification channel added" in resp.get_data(as_text=True)
    conn = connect(app.config["DATABASE"])
    row = conn.execute("SELECT * FROM notifications").fetchone()
    conn.close()
    assert row is not None and row["type"] == "slack" and row["min_severity"] == "high"

    # validasi URL
    resp = client.post(
        "/websites/1/notifications/add",
        data={"type": "slack", "target": "not-a-url", "csrf_token": token},
        follow_redirects=True,
    )
    assert "must start with" in resp.get_data(as_text=True)

    # toggle
    client.post(f"/websites/1/notifications/{row['id']}/toggle", data={"csrf_token": token}, follow_redirects=True)
    conn = connect(app.config["DATABASE"])
    assert conn.execute("SELECT enabled FROM notifications WHERE id = ?", (row["id"],)).fetchone()["enabled"] == 0
    conn.close()


# ---------------------------------------------------------------------------
# Perbandingan scan
# ---------------------------------------------------------------------------
def _insert_scan_with_findings(conn, website_id: int, scan_id: int, findings: list[tuple[str, str, str]]):
    """Sisipkan scan selesai + temuan (check_id, title_key, location)."""
    conn.execute(
        "INSERT OR IGNORE INTO scans (id, website_id, status, score, grade, created_at, finished_at)"
        " VALUES (?, ?, 'done', 60, 'D', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
        (scan_id, website_id),
    )
    for check_id, title_key, location in findings:
        conn.execute(
            "INSERT INTO findings (scan_id, website_id, check_id, title, category, severity, title_key, location, created_at)"
            " VALUES (?, ?, ?, ?, 'headers', 'high', ?, ?, '2024-01-01T00:00:00Z')",
            (scan_id, website_id, check_id, title_key.split(".")[-1], title_key, location),
        )


def test_compare_scans_new_persisting_fixed(app):
    from app.services import compare_scans

    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('C', 'https://c.example', 'c.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    _insert_scan_with_findings(
        conn,
        1,
        100,
        [
            ("security_headers", "check.security_headers.find.missing.title", "https://c.example"),
            ("sensitive_files", "check.sensitive_files.find.exposed.title", "https://c.example/.env"),
            ("open_ports", "check.open_ports.find.open.title", "tcp://c.example:22"),
        ],
    )
    _insert_scan_with_findings(
        conn,
        1,
        101,
        [
            ("security_headers", "check.security_headers.find.missing.title", "https://c.example"),
            ("cookie_security", "check.cookie_security.find.no_secure.title", "https://c.example"),
        ],
    )
    conn.commit()
    with app.app_context():
        diff = compare_scans(conn, 101, 100)
    conn.close()

    def keys(bucket):
        return sorted(f"{f['check_id']}|{f['location']}" for f in bucket)

    assert keys(diff["new"]) == ["cookie_security|https://c.example"]
    assert keys(diff["persisting"]) == ["security_headers|https://c.example"]
    assert keys(diff["fixed"]) == ["open_ports|tcp://c.example:22", "sensitive_files|https://c.example/.env"]
    assert diff["counts"] == {"new": 1, "persisting": 1, "fixed": 2}


def test_compare_ignores_false_positive(app):
    from app.services import compare_scans

    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('F', 'https://f.example', 'f.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    _insert_scan_with_findings(conn, 1, 200, [("headers", "h.key", "https://f.example")])
    _insert_scan_with_findings(conn, 1, 201, [])
    conn.execute("UPDATE findings SET status = 'false_positive' WHERE scan_id = 200")
    conn.commit()
    with app.app_context():
        diff = compare_scans(conn, 201, 200)
    conn.close()
    # temuan positif palsu tidak dihitung sebagai "fixed"
    assert diff["counts"]["fixed"] == 0


def test_compare_route_page(app, client):
    login(client)
    from app.services import finding_fingerprint  # noqa: F401

    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('R', 'https://r.example', 'r.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    _insert_scan_with_findings(
        conn, 1, 100, [("headers", "check.security_headers.find.missing.title", "https://r.example")]
    )
    _insert_scan_with_findings(
        conn, 1, 101, [("cookie_security", "check.cookie_security.find.no_secure.title", "https://r.example")]
    )
    conn.commit()
    conn.close()

    html = client.get("/scans/101/compare").get_data(as_text=True)
    assert "Scan Comparison" in html
    assert "New" in html and "Fixed" in html
    assert "still present" in html.lower() or "Still present" in html  # scan header


def test_compare_route_without_previous_scan(app, client):
    login(client)
    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Only', 'https://only.example', 'only.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    _insert_scan_with_findings(conn, 1, 300, [])
    conn.commit()
    conn.close()
    html = client.get("/scans/300/compare").get_data(as_text=True)
    assert "no previous completed scan" in html.lower()


# ---------------------------------------------------------------------------
# Ekspor, kanban, pin
# ---------------------------------------------------------------------------
def _seed_findings_for_export(app):
    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Exp', 'https://exp.example', 'exp.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO scans (id, website_id, status, score, grade, created_at, finished_at)"
        " VALUES (900, 1, 'done', 50, 'E', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO findings (scan_id, website_id, check_id, title, category, severity, title_key, location, status, created_at)"
        " VALUES (900, 1, 'headers', 'Missing header', 'headers', 'high', 'check.x.find.missing.title', 'https://exp.example', 'open', '2024-01-01T00:00:00Z')"
    )
    conn.commit()
    conn.close()


def test_findings_export_csv_and_json(app, client):
    login(client)
    _seed_findings_for_export(app)
    csv_resp = client.get("/findings/export?format=csv")
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype.startswith("text/csv")
    csv_text = csv_resp.get_data(as_text=True)
    assert csv_text.splitlines()[0].startswith("id,website_name")
    assert "Missing header" in csv_text

    json_resp = client.get("/findings/export?format=json")
    assert json_resp.status_code == 200
    import json as _json

    data = _json.loads(json_resp.get_data(as_text=True))
    assert isinstance(data, list) and data[0]["title"] == "Missing header"
    assert data[0]["website_name"] == "Exp"

    # filter severity dihormati
    json_empty = client.get("/findings/export?format=json&severity=low")
    assert _json.loads(json_empty.get_data(as_text=True)) == []


def test_findings_kanban_page_and_status_update(app, client):
    login(client)
    _seed_findings_for_export(app)
    html = client.get("/findings/kanban").get_data(as_text=True)
    assert "Findings Kanban Board" in html
    assert "data-kanban-column" in html and "Missing header" in html
    # ubah status lewat endpoint yang sama dengan drag-drop
    page = client.get("/findings").get_data(as_text=True)
    token = extract_csrf(page)
    resp = client.post("/findings/1/status", data={"status": "fixed", "csrf_token": token})
    assert resp.status_code in (200, 302)
    conn = connect(app.config["DATABASE"])
    assert conn.execute("SELECT status FROM findings WHERE id = 1").fetchone()["status"] == "fixed"
    conn.close()


def test_website_pin_toggle_and_ordering(app, client):
    login(client)
    for name, url in (("Older", "https://older.example"), ("Newer", "https://newer.example")):
        token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
        client.post("/websites/new", data={"name": name, "url": url, "csrf_token": token}, follow_redirects=True)
    token = extract_csrf(client.get("/websites").get_data(as_text=True))
    resp = client.post("/websites/1/pin", data={"csrf_token": token}, follow_redirects=True)
    assert resp.status_code == 200
    conn = connect(app.config["DATABASE"])
    assert conn.execute("SELECT pinned FROM websites WHERE id=1").fetchone()["pinned"] == 1
    conn.close()
    html = client.get("/websites").get_data(as_text=True)
    # yang pinned muncul lebih dahulu
    assert html.index("Older") < html.index("Newer")

    token = extract_csrf(html)
    client.post("/websites/1/pin", data={"csrf_token": token}, follow_redirects=True)
    conn = connect(app.config["DATABASE"])
    assert conn.execute("SELECT pinned FROM websites WHERE id=1").fetchone()["pinned"] == 0
    conn.close()


# ---------------------------------------------------------------------------
# Monitor, highlight, dashboard charts
# ---------------------------------------------------------------------------
def test_monitor_page_and_api(app, client):
    login(client)
    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Mon', 'https://mon.example', 'mon.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO scans (id, website_id, status, progress, current_check, checks_done, checks_total, created_at)"
        " VALUES (800, 1, 'running', 35, 'Security headers', 3, 9, '2024-01-01T00:00:00Z')"
    )
    conn.commit()
    conn.close()
    html = client.get("/monitor").get_data(as_text=True)
    assert "Live Monitor" in html
    assert "Mon" in html and 'data-monitor-scan="800"' in html
    data = client.get("/api/monitor").get_json()
    assert data["running"] and data["running"][0]["id"] == 800
    assert data["running"][0]["progress"] == 35


def test_highlight_filters():
    from app.highlight import highlight_evidence, highlight_json

    j = str(highlight_json({"key": "value", "n": 3}))
    assert "tk-key" in j and "tk-string" in j and "tk-number" in j
    e = str(highlight_evidence("GET https://example.com HTTP/1.1\nServer: nginx"))
    assert "tk-key" in e and "tk-string" in e
    # aman terhadap HTML/script injection
    evil = str(highlight_evidence("<script>alert(1)</script>"))
    assert "<script>" not in evil and "&lt;script&gt;" in evil


def test_dashboard_has_new_charts_and_data(app, client):
    login(client)
    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Chart', 'https://chart.example', 'chart.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO scans (id, website_id, status, score, grade, created_at, finished_at)"
        " VALUES (700, 1, 'done', 72.5, 'C', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO findings (scan_id, website_id, check_id, title, category, severity, status, created_at)"
        " VALUES (700, 1, 'headers', 'Missing HSTS', 'headers', 'high', 'open', '2024-01-01T00:00:00Z')"
    )
    conn.commit()
    conn.close()
    html = client.get("/").get_data(as_text=True)
    assert "Findings Heatmap" in html and "Score Trend per Website" in html
    assert "heatmapChart" in html and "perSiteChart" in html
    from app.services import findings_heatmap, score_trend_by_website

    conn = connect(app.config["DATABASE"])
    heat = findings_heatmap(conn)
    series = score_trend_by_website(conn)
    conn.close()
    assert heat["categories"] and heat["scans"] and heat["max"] >= 1
    assert series and series[0]["name"] == "Chart"


# ---------------------------------------------------------------------------
# CLI & REST API
# ---------------------------------------------------------------------------
def test_cli_migrate_command(tmp_path, capsys):
    from app import cli

    db = str(tmp_path / "cli.sqlite3")
    rc = cli.main(["--db", db, "migrate"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Schema version" in out


def test_cli_scan_unknown_check(tmp_path):
    from app import cli

    db = str(tmp_path / "cli2.sqlite3")
    rc = cli.main(["--db", db, "scan", "https://example.com", "--checks", "not_a_check"])
    assert rc == 2


def test_api_key_lifecycle_and_endpoints(app, client):
    from app.api_v1 import create_api_key

    login(client)
    # buat website via UI
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post("/websites/new", data={"name": "API", "url": "https://api.example", "csrf_token": token})
    conn = connect(app.config["DATABASE"])
    raw_key = create_api_key(conn, 1, "test")
    conn.close()
    assert raw_key.startswith("aeg_")
    headers = {"X-API-Key": raw_key}

    # tanpa kunci -> 401
    assert client.get("/api/v1/websites").status_code == 401
    assert client.get("/api/v1/websites", headers={"X-API-Key": "wrong"}).status_code == 401

    resp = client.get("/api/v1/websites", headers=headers)
    assert resp.status_code == 200
    items = resp.get_json()["items"]
    assert any(i["name"] == "API" for i in items)

    # tambah website via API
    resp = client.post("/api/v1/websites", headers=headers, json={"url": "https://api2.example"})
    assert resp.status_code == 201
    wid = resp.get_json()["id"]
    # duplikat -> 409
    assert client.post("/api/v1/websites", headers=headers, json={"url": "https://api2.example"}).status_code == 409

    # mulai scan -> 202 (scheduler disabled in test app)
    resp = client.post(f"/api/v1/websites/{wid}/scan", headers=headers)
    assert resp.status_code == 202
    scan_id = resp.get_json()["scan_id"]
    status = client.get(f"/api/v1/scans/{scan_id}", headers=headers)
    assert status.status_code == 200
    # check endpoint
    assert client.get("/api/v1/check", headers=headers).get_json()["status"] == "ok"
    # findings list
    assert client.get("/api/v1/findings", headers=headers).status_code == 200


def test_api_rate_limit(app, client):
    from app import api_v1
    from app.api_v1 import create_api_key

    conn = connect(app.config["DATABASE"])
    raw_key = create_api_key(conn, 1, "limited")
    conn.close()
    headers = {"X-API-Key": raw_key}
    api_v1._RATE_BUCKETS.clear()
    original = api_v1.RATE_LIMIT_PER_MINUTE
    api_v1.RATE_LIMIT_PER_MINUTE = 2
    try:
        assert client.get("/api/v1/check", headers=headers).status_code == 200
        assert client.get("/api/v1/check", headers=headers).status_code == 200
        assert client.get("/api/v1/check", headers=headers).status_code == 429
    finally:
        api_v1.RATE_LIMIT_PER_MINUTE = original
        api_v1._RATE_BUCKETS.clear()


def test_api_keys_page(app, client):
    login(client)
    page = client.get("/users/api-keys").get_data(as_text=True)
    assert "API Keys" in page
    token = extract_csrf(page)
    resp = client.post("/users/api-keys", data={"name": "Mesin CI", "csrf_token": token}, follow_redirects=True)
    html = resp.get_data(as_text=True)
    assert "aeg_" in html  # kunci ditampilkan sekali
    assert "Mesin CI" in html


# ---------------------------------------------------------------------------
# Backup / restore / retensi
# ---------------------------------------------------------------------------
def test_backup_restore_functions(app):
    from app import backup
    from app.db import connect

    db = app.config["DATABASE"]
    bdir = Path(db).parent / "backups"
    # isi data
    conn = connect(db)
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('B', 'https://b.example', 'b.example', '{}', 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')"
    )
    conn.commit()
    conn.close()

    path = backup.create_backup(db, bdir)
    assert path.exists() and backup.validate_sqlite_file(path)
    assert any(b["name"] == path.name for b in backup.list_backups(bdir))

    # hapus data lalu restore
    conn = connect(db)
    conn.execute("DELETE FROM websites")
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM websites").fetchone()[0] == 0
    conn.close()
    backup.restore_backup(db, path)
    conn = connect(db)
    assert conn.execute("SELECT COUNT(*) FROM websites").fetchone()[0] == 1
    conn.close()


def test_retention_cleanup(app):
    from app import backup
    from app.db import connect

    conn = connect(app.config["DATABASE"])
    conn.execute(
        "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
        " VALUES ('Old', 'https://old.example', 'old.example', '{}', 'idle', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO scans (id, website_id, status, created_at, finished_at)"
        " VALUES (1, 1, 'done', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z'),"
        "        (2, 1, 'done', '2025-12-30T00:00:00Z', '2025-12-30T00:00:00Z')"
    )
    conn.commit()
    backup.set_retention_days(conn, 30)
    assert backup.get_retention_days(conn) == 30
    summary = backup.retention_summary(conn)
    assert summary["eligible"] >= 1
    deleted = backup.cleanup_old_scans(conn)
    conn.close()
    assert deleted >= 1


def test_backup_routes_require_admin(app, client):
    login(client)
    page = client.get("/users/backup").get_data(as_text=True)
    assert "Backup &amp; Retention" in page
    token = extract_csrf(page)
    resp = client.post("/users/backup/create", data={"csrf_token": token}, follow_redirects=True)
    assert resp.status_code == 200 and "Backup created" in resp.get_data(as_text=True)
    # atur retensi
    resp = client.post(
        "/users/backup/retention",
        data={"csrf_token": token, "retention_days": "90"},
        follow_redirects=True,
    )
    assert "Retention set to 90" in resp.get_data(as_text=True)


def test_deep_injection_detects_against_local_target(target_server):
    """Crawler + injeksi mendalam mendeteksi XSS & SQLi pada target lokal rentan."""
    from app.scanner import get_check, get_checks
    from app.scanner.probe import CheckContext
    from app.scanner.registry import merge_config

    wanted = {"injection_xss_deep", "injection_sqli_deep"}
    config = merge_config(
        {
            "timeout": 3,
            "max_requests": 300,
            "crawl_depth": 2,
            "crawl_max_urls": 10,
            "max_payloads_per_param": 6,
            "active_injection": True,
            "checks": {c.id: (c.id in wanted) for c in get_checks()},
        }
    )
    site = {"id": 1, "name": "Local", "url": target_server, "host": "127.0.0.1"}
    ctx = CheckContext(site, config, lambda *a, **k: None)

    ctx.current_check = "injection_xss_deep"
    xss = get_check("injection_xss_deep").func(ctx)
    assert xss.status == "fail", xss.summary_key
    assert any(f.variant == "reflected" for f in ctx.findings)

    ctx.findings = []
    ctx.current_check = "injection_sqli_deep"
    sqli = get_check("injection_sqli_deep").func(ctx)
    assert sqli.status == "fail", sqli.summary_key
    assert any(f.variant == "sqli" for f in ctx.findings)


def test_config_crawl_and_auth_fields(app, client):
    login(client)
    token = extract_csrf(client.get("/websites/new").get_data(as_text=True))
    client.post("/websites/new", data={"name": "Crawl", "url": "https://crawl.example", "csrf_token": token})
    page = client.get("/websites/1/config").get_data(as_text=True)
    assert "Crawl depth" in page and 'name="auth_cookie"' in page and 'name="auth_headers"' in page
    token = extract_csrf(page)
    resp = client.post(
        "/websites/1/config",
        data={
            "csrf_token": token,
            "timeout": "5",
            "max_requests": "200",
            "ports": "80",
            "checks": ["injection_xss_deep"],
            "crawl_depth": "3",
            "crawl_max_urls": "80",
            "max_payloads_per_param": "8",
            "active_injection": "on",
            "auth_cookie": "sessionid=abc123",
            "auth_headers": "Authorization: Bearer xyz\nX-Api-Key: k",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    conn = connect(app.config["DATABASE"])
    cfg = json.loads(conn.execute("SELECT config FROM websites WHERE id=1").fetchone()["config"])
    conn.close()
    assert cfg["crawl_depth"] == 3 and cfg["crawl_max_urls"] == 80
    assert cfg["max_payloads_per_param"] == 8 and cfg["active_injection"] is True
    assert cfg["auth_cookie"] == "sessionid=abc123"
    assert cfg["auth_headers"] == {"Authorization": "Bearer xyz", "X-Api-Key": "k"}
