"""REST API v1 dengan kunci API per pengguna dan pembatasan laju.

Autentikasi: header ``X-API-Key: <key>``. Kunci disimpan sebagai hash SHA-256
di tabel ``api_keys``. Pembatasan laju berbasis token bucket sederhana per
kunci (default 60 permintaan/menit).

Endpoint:
- GET  /api/v1/websites                daftar website
- POST /api/v1/websites                tambah website (body JSON: name, url, notes)
- GET  /api/v1/websites/<id>/scans     riwayat scan sebuah website
- POST /api/v1/websites/<id>/scan      jalankan scan (background)
- GET  /api/v1/scans/<id>              status & ringkasan scan
- GET  /api/v1/findings                daftar temuan (filter severity, status, website)
- GET  /api/v1/check                              daftar check tersedia

CSRF tidak berlaku untuk API berbasis kunci; mengandalkan header X-API-Key.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from functools import wraps
from typing import Any

from flask import Blueprint, g, jsonify, request

from .db import get_db, utcnow
from .scanner.http_utils import normalize_target

api_bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

RATE_LIMIT_PER_MINUTE = 60


def _hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def create_api_key(conn, user_id: int, name: str) -> str:
    """Buat kunci API baru; kembalikan kunci mentah (hanya ditampilkan sekali)."""
    raw = "aeg_" + secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO api_keys (user_id, name, key_hash, created_at, enabled) VALUES (?, ?, ?, ?, 1)",
        (user_id, name[:80], _hash_key(raw), utcnow()),
    )
    conn.commit()
    return raw


# State rate limit sederhana di memori: key_hash -> [timestamps]
_RATE_BUCKETS: dict[str, list[float]] = {}


def _rate_limited(key_hash: str) -> bool:
    now = time.time()
    window = _RATE_BUCKETS.setdefault(key_hash, [])
    cutoff = now - 60
    while window and window[0] < cutoff:
        window.pop(0)
    if len(window) >= RATE_LIMIT_PER_MINUTE:
        return True
    window.append(now)
    return False


def api_key_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        raw = request.headers.get("X-API-Key") or ""
        if not raw:
            return jsonify({"error": "missing_api_key"}), 401
        key_hash = _hash_key(raw)
        conn = get_db()
        row = conn.execute(
            "SELECT k.*, u.username, u.role FROM api_keys k JOIN users u ON u.id = k.user_id WHERE k.key_hash = ? AND k.enabled = 1",
            (key_hash,),
        ).fetchone()
        if row is None:
            return jsonify({"error": "invalid_api_key"}), 401
        if _rate_limited(key_hash):
            return jsonify({"error": "rate_limited"}), 429
        conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (utcnow(), row["id"]))
        conn.commit()
        g.api_user = dict(row)
        return view(*args, **kwargs)

    return wrapped


@api_bp.get("/websites")
@api_key_required
def list_websites():
    rows = (
        get_db()
        .execute("SELECT id, name, url, host, last_score, last_scan_at, status, pinned FROM websites ORDER BY id")
        .fetchall()
    )
    return jsonify({"items": [dict(r) for r in rows]})


@api_bp.post("/websites")
@api_key_required
def add_website():
    payload = request.get_json(silent=True) or {}
    name = (payload.get("name") or "").strip()
    raw_url = (payload.get("url") or "").strip()
    if not raw_url:
        return jsonify({"error": "url_required"}), 400
    try:
        url, host = normalize_target(raw_url)
    except ValueError as exc:
        return jsonify({"error": "invalid_url", "detail": str(exc)}), 400
    conn = get_db()
    if conn.execute("SELECT 1 FROM websites WHERE url = ?", (url,)).fetchone():
        return jsonify({"error": "already_exists"}), 409
    cur = conn.execute(
        "INSERT INTO websites (name, url, host, notes, config, status, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, '{}', 'idle', ?, ?)",
        (name or host, url, host, (payload.get("notes") or "")[:2000], utcnow(), utcnow()),
    )
    conn.commit()
    return jsonify({"id": cur.lastrowid, "url": url, "host": host}), 201


@api_bp.get("/websites/<int:website_id>/scans")
@api_key_required
def list_scans(website_id: int):
    rows = (
        get_db()
        .execute(
            "SELECT id, status, progress, score, grade, findings_count, created_at, finished_at"
            " FROM scans WHERE website_id = ? ORDER BY id DESC",
            (website_id,),
        )
        .fetchall()
    )
    return jsonify({"items": [dict(r) for r in rows]})


@api_bp.post("/websites/<int:website_id>/scan")
@api_key_required
def start_scan(website_id: int):
    conn = get_db()
    site = conn.execute("SELECT * FROM websites WHERE id = ?", (website_id,)).fetchone()
    if site is None:
        return jsonify({"error": "not_found"}), 404
    active = conn.execute(
        "SELECT id FROM scans WHERE website_id = ? AND status IN ('queued','running')", (website_id,)
    ).fetchone()
    if active:
        return jsonify({"error": "scan_in_progress", "scan_id": active["id"]}), 409
    cur = conn.execute(
        "INSERT INTO scans (website_id, status, config, created_at, trigger) VALUES (?, 'queued', ?, ?, 'api')",
        (website_id, site["config"] or "{}", utcnow()),
    )
    conn.execute("UPDATE websites SET status = 'running', updated_at = ? WHERE id = ?", (utcnow(), website_id))
    conn.commit()
    from flask import current_app

    current_app.extensions["scan_runner"].submit(cur.lastrowid, None)
    return jsonify({"scan_id": cur.lastrowid, "status": "queued"}), 202


@api_bp.get("/scans/<int:scan_id>")
@api_key_required
def get_scan(scan_id: int):
    conn = get_db()
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return jsonify({"error": "not_found"}), 404
    findings = conn.execute(
        "SELECT id, severity, title, location, status FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)
    ).fetchall()
    return jsonify({**dict(scan), "findings": [dict(f) for f in findings]})


@api_bp.get("/findings")
@api_key_required
def list_findings():
    conn = get_db()
    sql = "SELECT id, website_id, scan_id, check_id, severity, title, location, status FROM findings WHERE 1=1"
    params: list[Any] = []
    for field in ("severity", "status"):
        val = request.args.get(field)
        if val:
            sql += f" AND {field} = ?"
            params.append(val)
    if request.args.get("website", type=int):
        sql += " AND website_id = ?"
        params.append(request.args.get("website", type=int))
    sql += " ORDER BY id DESC LIMIT 500"
    rows = conn.execute(sql, params).fetchall()
    return jsonify({"items": [dict(r) for r in rows]})


@api_bp.get("/check")
@api_key_required
def health():
    return jsonify({"status": "ok", "user": g.api_user.get("username"), "time": utcnow()})
