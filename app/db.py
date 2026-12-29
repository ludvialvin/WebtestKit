"""Lapisan database SQLite untuk Aegira.

Semua waktu disimpan sebagai string ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ").
Koneksi untuk web request memakai `get_db()` (terikat ke flask.g), sedangkan
worker pemindaian membuka koneksi sendiri lewat `connect()`.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS websites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    config TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'idle',
    last_scan_at TEXT,
    last_score REAL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    schedule_enabled INTEGER NOT NULL DEFAULT 0,
    schedule_frequency TEXT NOT NULL DEFAULT 'daily'
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'queued',
    progress INTEGER NOT NULL DEFAULT 0,
    current_check TEXT,
    config TEXT NOT NULL DEFAULT '{}',
    score REAL,
    grade TEXT,
    checks_total INTEGER NOT NULL DEFAULT 0,
    checks_done INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS check_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL,
    score REAL,
    summary TEXT,
    details TEXT NOT NULL DEFAULT '{}',
    duration_ms INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'medium',
    description TEXT,
    evidence TEXT,
    recommendation TEXT,
    location TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    title_key TEXT DEFAULT '',
    description_key TEXT DEFAULT '',
    recommendation_key TEXT DEFAULT '',
    params TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS scan_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    username TEXT,
    user_id INTEGER,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
    frequency TEXT NOT NULL DEFAULT 'daily',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    next_run_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    target TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    min_severity TEXT NOT NULL DEFAULT 'critical',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_website ON scans(website_id, id);
CREATE INDEX IF NOT EXISTS idx_check_results_scan ON check_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_website ON findings(website_id);
CREATE INDEX IF NOT EXISTS idx_scan_logs_scan ON scan_logs(scan_id, id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_schedules_website ON schedules(website_id);
CREATE INDEX IF NOT EXISTS idx_notifications_website ON notifications(website_id);
CREATE INDEX IF NOT EXISTS idx_findings_key ON findings(website_id, check_id, title_key);
"""

DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "admin123"


def utcnow() -> str:
    """Waktu UTC saat ini dalam format ISO-8601 singkat."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(db_path: str | os.PathLike[str]) -> sqlite3.Connection:
    """Buka koneksi SQLite (default) atau PostgreSQL bila DATABASE_URL diset.

    PostgreSQL didukung lewat ``DATABASE_URL=postgresql://...``; bila tidak
    diset, koneksi SQLite dengan WAL & foreign key seperti biasa.
    """
    from .db_compat import connect_database, is_postgres_url

    if is_postgres_url(os.environ.get("DATABASE_URL")):
        return connect_database(db_path)  # type: ignore[return-value]
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(exc: BaseException | None = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_database(
    db_path: str | os.PathLike[str],
    admin_username: str | None = None,
    admin_password: str | None = None,
) -> dict[str, Any]:
    """Buat tabel bila belum ada dan seed akun admin pertama.

    Mengembalikan info pembuatan akun: {"created": bool, "username": str,
    "used_default_password": bool}.
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
        # Migrasi berversi (ringan): dijalankan setelah skema dasar dibuat.
        from .migrations import apply_migrations

        apply_migrations(conn)
        row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
        created = False
        username = admin_username or os.environ.get("ADMIN_USERNAME") or DEFAULT_ADMIN_USERNAME
        password = admin_password or os.environ.get("ADMIN_PASSWORD") or DEFAULT_ADMIN_PASSWORD
        if row["c"] == 0:
            must_change = 1 if password == DEFAULT_ADMIN_PASSWORD else 0
            conn.execute(
                "INSERT INTO users (username, password_hash, role, must_change_password, created_at)"
                " VALUES (?, ?, 'admin', ?, ?)",
                (username, generate_password_hash(password), must_change, utcnow()),
            )
            created = True
        conn.commit()
        return {
            "created": created,
            "username": username,
            "used_default_password": created and password == DEFAULT_ADMIN_PASSWORD,
        }
    finally:
        conn.close()


def _migrate(conn: sqlite3.Connection) -> None:
    """Tambahkan kolom baru pada database lama tanpa kehilangan data."""
    migrations = [
        ("findings", "title_key", "TEXT DEFAULT ''"),
        ("findings", "description_key", "TEXT DEFAULT ''"),
        ("findings", "recommendation_key", "TEXT DEFAULT ''"),
        ("findings", "params", "TEXT NOT NULL DEFAULT '{}'"),
        ("websites", "pinned", "INTEGER NOT NULL DEFAULT 0"),
        ("websites", "schedule_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("websites", "schedule_frequency", "TEXT NOT NULL DEFAULT 'daily'"),
        ("scans", "trigger", "TEXT NOT NULL DEFAULT 'manual'"),
    ]
    for table, column, ddl in migrations:
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    conn.commit()


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None
