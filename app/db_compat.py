"""Lapisan koneksi database yang mendukung SQLite (default) dan PostgreSQL.

Penggunaan:
- SQLite: ``DATABASE`` berisi path file (perilaku lama).
- PostgreSQL: set ``DATABASE_URL=postgresql://user:pass@host:5432/aegira``
  (atau ``DATABASE`` berawalan ``postgres://``).

``connect()`` mengembalikan koneksi yang kompatibel dengan ``sqlite3.Row``-style
akses (``row["kolom"]``): untuk PostgreSQL kita memakai ``RealDictRow``-like
wrapper melalui ``psycopg2.extras.RealDictCursor`` dan mengadaptasi placeholder
``?`` menjadi ``%s`` lewat ``_PgConnection``.

Catatan: fitur tertentu (VACUUM INTO untuk backup, PRAGMA) hanya berlaku di
SQLite. Aplikasi tetap berjalan dengan SQL terstandar lainnya.
"""

from __future__ import annotations

import os
import sqlite3
from typing import Any


def is_postgres_url(url: str | None) -> bool:
    return bool(url) and url.startswith(("postgresql://", "postgres://"))


class _PgCursor:
    """Adaptor kursor: menerjemahkan placeholder '?' menjadi '%s'."""

    def __init__(self, cursor):
        self._cursor = cursor

    @staticmethod
    def _adapt(sql: str) -> str:
        return sql.replace("?", "%s")

    def execute(self, sql: str, params: Any = None):
        self._cursor.execute(self._adapt(sql), params)
        return self._cursor

    def executemany(self, sql: str, seq: Any):
        self._cursor.executemany(self._adapt(sql), seq)
        return self._cursor

    def executescript(self, sql: str):
        self._cursor.execute(sql)

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    def __iter__(self):
        return iter(self._cursor)

    def close(self):
        self._cursor.close()


class PgConnection:
    """Pembungkus koneksi psycopg2 agar API mirip sqlite3.Connection."""

    def __init__(self, dsn: str):
        import psycopg2
        import psycopg2.extras

        self._conn = psycopg2.connect(dsn)
        self._conn.autocommit = False
        self._psycopg2_extras = psycopg2.extras

    def execute(self, sql: str, params: Any = None):
        cur = self._conn.cursor(cursor_factory=self._psycopg2_extras.RealDictCursor)
        cur.execute(sql.replace("?", "%s"), params)
        return _PgCursor(cur)

    def executemany(self, sql: str, seq: Any):
        cur = self._conn.cursor()
        cur.executemany(sql.replace("?", "%s"), seq)
        return _PgCursor(cur)

    def executescript(self, sql: str):
        cur = self._conn.cursor()
        cur.execute(sql)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def connect_database(db_path: str | os.PathLike[str], db_url: str | None = None):
    """Buka koneksi SQLite (path) atau PostgreSQL (DATABASE_URL)."""
    url = db_url or os.environ.get("DATABASE_URL") or ""
    if is_postgres_url(url):
        return PgConnection(url)
    return _sqlite_connect(db_path)


def _sqlite_connect(db_path: str | os.PathLike[str]):
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn
