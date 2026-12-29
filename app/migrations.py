"""Migrasi skema SQLite ringan dengan versi tersimpan.

Tabel ``schema_migrations`` menyimpan versi yang sudah diterapkan. Setiap
migrasi adalah fungsi ``(conn) -> None`` yang idempoten. Menambah perubahan
skema di masa depan cukup menambahkan entri ke ``MIGRATIONS``; ``apply_migrations``
menjalankan yang belum tercatat.
"""

from __future__ import annotations

import sqlite3
from typing import Callable

# Versi skema saat ini (dinaikkan saat menambah migrasi baru).
SCHEMA_VERSION = 3


def _add_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def _migration_1_i18n_keys(conn: sqlite3.Connection) -> None:
    """Kolom kunci terjemahan pada findings."""
    _add_column(conn, "findings", "title_key", "TEXT DEFAULT ''")
    _add_column(conn, "findings", "description_key", "TEXT DEFAULT ''")
    _add_column(conn, "findings", "recommendation_key", "TEXT DEFAULT ''")
    _add_column(conn, "findings", "params", "TEXT NOT NULL DEFAULT '{}'")


def _migration_2_multiuser_features(conn: sqlite3.Connection) -> None:
    """Kolom fitur multi-user, penjadwalan, bookmark, dan tabel baru."""
    _add_column(conn, "websites", "pinned", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "websites", "schedule_enabled", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "websites", "schedule_frequency", "TEXT NOT NULL DEFAULT 'daily'")
    _add_column(conn, "scans", "trigger", "TEXT NOT NULL DEFAULT 'manual'")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            username TEXT,
            user_id INTEGER,
            action TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL DEFAULT ''
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
            frequency TEXT NOT NULL DEFAULT 'daily',
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run_at TEXT,
            next_run_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            website_id INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
            type TEXT NOT NULL,
            target TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            min_severity TEXT NOT NULL DEFAULT 'critical',
            created_at TEXT NOT NULL
        )"""
    )


def _migration_3_retention(conn: sqlite3.Connection) -> None:
    """Tabel settings untuk kebijakan retensi & API keys."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS api_keys ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,"
        " name TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, last_used_at TEXT,"
        " enabled INTEGER NOT NULL DEFAULT 1)"
    )
    conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")


MIGRATIONS: list[tuple[int, Callable[[sqlite3.Connection], None]]] = [
    (1, _migration_1_i18n_keys),
    (2, _migration_2_multiuser_features),
    (3, _migration_3_retention),
]


def current_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations").fetchone()
    return int(row[0]) if row else 0


def apply_migrations(conn: sqlite3.Connection) -> list[int]:
    """Jalankan migrasi yang belum diterapkan. Mengembalikan versi yang dijalankan."""
    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
    applied = current_version(conn)
    ran: list[int] = []
    from .db import utcnow

    for version, func in MIGRATIONS:
        if version <= applied:
            continue
        func(conn)
        conn.execute(
            "INSERT OR REPLACE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (version, utcnow()),
        )
        conn.commit()
        ran.append(version)
    return ran
