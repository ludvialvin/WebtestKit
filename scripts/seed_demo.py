#!/usr/bin/env python3
"""Isi database dengan data demo untuk mencoba dashboard.

Menjalankan server target lokal (sengaja rentan) lalu memindainya sehingga
dashboard menampilkan grafik dan temuan nyata. Target demo hanya mendengarkan
di 127.0.0.1.

Contoh:
    python scripts/seed_demo.py
    python scripts/seed_demo.py --db data/demo.sqlite3
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from flask import Flask, Response, make_response, request  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import bootstrap_db, create_app  # noqa: E402
from app.db import connect, utcnow  # noqa: E402
from app.scanner.engine import run_scan  # noqa: E402

DEMO_CONFIG_FAST = {
    "timeout": 2,
    "max_requests": 60,
    "ports": [80, 443],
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


def make_demo_target() -> Flask:
    target = Flask("demo-target")

    @target.after_request
    def headers(response):
        response.headers["Server"] = "DemoServer/1.0"
        response.headers["X-Powered-By"] = "PHP/8.1"
        if request.path == "/search":
            response.headers["Access-Control-Allow-Origin"] = "*"
        return response

    @target.get("/")
    def index():
        resp = make_response(
            """<!doctype html><html><head><title>Demo Target</title>
            <meta name="generator" content="WordPress 6.2"></head>
            <body><h1>Halo dari target demo</h1>
            <a href="/search?q=test">Cari</a>
            <a href="/redirect?next=/">Ke beranda</a>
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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=str(ROOT / "data" / "aegira.sqlite3"))
    args = parser.parse_args()

    app = create_app({"DATABASE": args.db})
    bootstrap_db(app)
    target = make_demo_target()
    server = make_server("127.0.0.1", 0, target, threaded=True)
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()
    demo_url = f"http://127.0.0.1:{port}"
    print(f"[i] Target demo: {demo_url}")

    conn = connect(args.db)
    if conn.execute("SELECT 1 FROM websites WHERE url = ?", (demo_url,)).fetchone():
        print("[i] Data demo sudah ada, dilewati.")
        server.shutdown()
        return 0

    sites = [
        ("Demo Target", demo_url, "Target lokal sengaja rentan untuk demo"),
        ("Contoh Docs", "https://example.com", "Situs contoh (tidak dipindai)"),
    ]
    now = utcnow()
    ids: list[int] = []
    for name, url, notes in sites:
        host = url.split("://", 1)[1].split("/")[0]
        cur = conn.execute(
            "INSERT INTO websites (name, url, host, notes, config, status, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, 'idle', ?, ?)",
            (name, url, host, notes, "{}", now, now),
        )
        ids.append(cur.lastrowid)
    conn.commit()

    # scan data untuk website demo
    conn.execute(
        "UPDATE websites SET config = ? WHERE id = ?",
        (json.dumps(DEMO_CONFIG_FAST), ids[0]),
    )
    conn.commit()
    scan_cur = conn.execute(
        "INSERT INTO scans (website_id, status, config, created_at) VALUES (?, 'queued', ?, ?)",
        (ids[0], json.dumps(DEMO_CONFIG_FAST), now),
    )
    conn.commit()
    scan_id = scan_cur.lastrowid
    print(f"[i] Menjalankan scan demo #{scan_id} …")
    result = run_scan(conn, scan_id)
    conn.close()
    print(f"[i] Selesai: {result}")
    server.shutdown()
    print(f"[i] Data demo tersimpan di {args.db}")
    print("[i] Jalankan aplikasi: .venv/bin/python run.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
