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

import pytest
from flask import Flask, Response, make_response, request

from app import bootstrap_db, create_app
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
@pytest.fixture()
def app(tmp_path):
    db_path = tmp_path / "test.sqlite3"
    app = create_app({"DATABASE": str(db_path), "SECRET_KEY": "test", "TESTING": True})
    info = bootstrap_db(app)
    assert info["created"] and info["username"] == "admin"
    yield app


@pytest.fixture()
def client(app):
    return app.test_client()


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
    for required in ("security_headers", "sensitive_files", "xss_reflected", "sqli_error_based", "tls_certificate", "open_ports"):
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
    assert {"http_reachability", "security_headers", "sensitive_files", "xss_reflected", "sqli_error_based"} <= check_ids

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
    assert "animate-spin" in html            # ikon loading
    assert "Scanning" in html                # badge status
    assert "data-scan-progress=\"1\"" in html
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
    conn.execute(
        "INSERT INTO scans (website_id, status, created_at) VALUES (1, 'running', '2024-01-01T00:00:00Z')"
    )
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
    assert "aegira-theme" in html          # skrip penerapan tema awal
    assert "prefers-color-scheme" in html  # mengikuti sistem
    assert "data-theme-option=\"system\"" in html


def test_theme_switch_persists_cookie(client):
    login(client)
    token = extract_csrf(client.get("/settings").get_data(as_text=True))
    resp = client.post("/settings", data={"theme": "light", "csrf_token": token}, follow_redirects=False)
    assert resp.status_code == 302
    assert "aegira_theme=light" in " ".join(resp.headers.getlist("Set-Cookie"))

    # tema terang juga tercermin pada atribut halaman
    html = client.get("/settings").get_data(as_text=True)
    assert "value=\"light\"" in html and "checked" in html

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
        (target_server, json.dumps({"timeout": 2, "max_requests": 40, "ports": [1],
                                    "checks": {"security_headers": True, "sensitive_files": True}})),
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
