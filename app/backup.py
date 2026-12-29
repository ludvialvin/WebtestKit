"""Backup/restore database dan retensi data untuk Aegira.

Backup memakai SQLite ``VACUUM INTO`` agar menghasilkan salinan konsisten tanpa
menghentikan aplikasi. Restore memerlukan hak admin dan memverifikasi file
SQLite sebelum menimpa.

Retensi menghapus scan (beserta temuan/check/log via foreign key cascade) yang
lebih tua dari ambang kebijakan. Kebijakan disimpan di tabel ``settings``
sebagai ``retention_days`` (0 = nonaktif).
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Backup / restore
# ---------------------------------------------------------------------------
def create_backup(db_path: str | Path, backup_dir: str | Path) -> Path:
    """Buat salinan konsisten database; kembalikan path file backup."""
    source = Path(db_path)
    target_dir = Path(backup_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    target = target_dir / f"aegira-backup-{stamp}.sqlite3"
    conn = sqlite3.connect(str(source))
    try:
        conn.execute("VACUUM INTO ?", (str(target),))
    finally:
        conn.close()
    return target


def list_backups(backup_dir: str | Path) -> list[dict[str, Any]]:
    directory = Path(backup_dir)
    if not directory.exists():
        return []
    items = []
    for path in sorted(directory.glob("aegira-backup-*.sqlite3"), reverse=True):
        stat = path.stat()
        items.append(
            {
                "name": path.name,
                "size": stat.st_size,
                "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )
    return items


def validate_sqlite_file(path: str | Path) -> bool:
    """Pastikan file adalah SQLite yang bisa dibaca dan memiliki tabel inti."""
    try:
        conn = sqlite3.connect(str(path))
        try:
            names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            return {"websites", "scans", "findings", "users"}.issubset(names)
        finally:
            conn.close()
    except Exception:
        return False


def restore_backup(db_path: str | Path, backup_file: str | Path) -> bool:
    """Ganti database aktif dengan isi file backup (setelah validasi)."""
    if not validate_sqlite_file(backup_file):
        raise ValueError("File backup bukan database Aegira yang valid")
    source = sqlite3.connect(str(backup_file))
    dest = sqlite3.connect(str(db_path))
    try:
        source.backup(dest)
    finally:
        source.close()
        dest.close()
    return True


# ---------------------------------------------------------------------------
# Retensi data
# ---------------------------------------------------------------------------
RETENTION_KEY = "retention_days"


def get_retention_days(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (RETENTION_KEY,)).fetchone()
    try:
        return max(0, int(row["value"])) if row else 0
    except (TypeError, ValueError):
        return 0


def set_retention_days(conn: sqlite3.Connection, days: int) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (RETENTION_KEY, str(int(days))),
    )
    conn.commit()


def cleanup_old_scans(conn: sqlite3.Connection, days: int | None = None) -> int:
    """Hapus scan selesai/gagal yang lebih tua dari ``days`` hari. 0 = nonaktif."""
    if days is None:
        days = get_retention_days(conn)
    if days <= 0:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = conn.execute(
        "DELETE FROM scans WHERE status IN ('done','failed') AND COALESCE(finished_at, created_at) < ?",
        (cutoff,),
    )
    conn.commit()
    return cur.rowcount


def retention_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    days = get_retention_days(conn)
    cutoff = None
    if days > 0:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    eligible = 0
    if cutoff:
        eligible = conn.execute(
            "SELECT COUNT(*) AS c FROM scans WHERE status IN ('done','failed') AND COALESCE(finished_at, created_at) < ?",
            (cutoff,),
        ).fetchone()["c"]
    total = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"]
    return {"days": days, "eligible": eligible, "total_scans": total}
