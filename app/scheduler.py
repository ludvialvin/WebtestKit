"""Scheduler pemindaian otomatis.

Berjalan di daemon thread dan mengecek tabel ``schedules`` setiap interval.
Ketika waktunya tiba (``next_run_at`` <= sekarang), scan baru dibuat dan
dikirim ke ``ScanRunner``. Frekuensi didukung: ``hourly``, ``daily``,
``weekly``.

Scheduler dibuat agar aman dipanggil beberapa kali (idempotent) dan bisa
dimatikan lewat konfigurasi untuk pengujian.
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .db import connect, utcnow

FREQUENCIES = {
    "hourly": timedelta(hours=1),
    "daily": timedelta(days=1),
    "weekly": timedelta(weeks=1),
}

FREQUENCY_META = {
    "hourly": {"en": "Hourly", "id": "Tiap jam"},
    "daily": {"en": "Daily", "id": "Harian"},
    "weekly": {"en": "Weekly", "id": "Mingguan"},
}


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _format_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_next_run(frequency: str, from_time: datetime | None = None) -> str:
    """Hitung waktu berikutnya (ISO UTC) berdasarkan frekuensi."""
    delta = FREQUENCIES.get(frequency, FREQUENCIES["daily"])
    base = from_time or datetime.now(timezone.utc)
    return _format_iso(base + delta)


class Scheduler:
    """Daemon thread yang menjalankan pemindaian terjadwal."""

    def __init__(
        self,
        db_path: str,
        runner: Any,
        interval_seconds: int = 60,
        db_factory: Callable[[str], Any] = connect,
    ):
        self.db_path = db_path
        self.runner = runner
        self.interval_seconds = max(5, int(interval_seconds))
        self.db_factory = db_factory
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="aegira-scheduler", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=2)

    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _loop(self) -> None:
        # Beri jeda awal agar server selesai start.
        self._stop.wait(min(3, self.interval_seconds))
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # scheduler tidak boleh mati karena satu error
                pass
            self._stop.wait(self.interval_seconds)

    def tick(self, now: datetime | None = None) -> list[int]:
        """Jalankan semua jadwal yang jatuh tempo. Kembalikan id scan baru."""
        current = now or datetime.now(timezone.utc)
        conn = self.db_factory(self.db_path)
        started: list[int] = []
        try:
            due = conn.execute(
                "SELECT s.*, w.config AS website_config, w.name AS website_name, w.url AS website_url"
                " FROM schedules s JOIN websites w ON w.id = s.website_id"
                " WHERE s.enabled = 1 AND s.next_run_at IS NOT NULL AND s.next_run_at <= ?",
                (_format_iso(current),),
            ).fetchall()
            for row in due:
                schedule = dict(row)
                website_id = schedule["website_id"]
                # jangan dobel dengan scan yang masih berjalan
                active = conn.execute(
                    "SELECT 1 FROM scans WHERE website_id = ? AND status IN ('queued','running')",
                    (website_id,),
                ).fetchone()
                next_at = compute_next_run(schedule["frequency"], current)
                if active:
                    conn.execute(
                        "UPDATE schedules SET next_run_at = ?, updated_at = ? WHERE id = ?",
                        (next_at, utcnow(), schedule["id"]),
                    )
                    conn.commit()
                    continue
                scan_cur = conn.execute(
                    "INSERT INTO scans (website_id, status, config, created_at, trigger)"
                    " VALUES (?, 'queued', ?, ?, 'schedule')",
                    (website_id, schedule["website_config"] or "{}", utcnow()),
                )
                scan_id = scan_cur.lastrowid
                conn.execute(
                    "UPDATE schedules SET last_run_at = ?, next_run_at = ?, updated_at = ? WHERE id = ?",
                    (utcnow(), next_at, utcnow(), schedule["id"]),
                )
                conn.commit()
                self.runner.submit(scan_id, None)
                started.append(scan_id)
            return started
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Helper CRUD jadwal (dipanggil dari route)
# ---------------------------------------------------------------------------
def get_schedule(conn: Any, website_id: int) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM schedules WHERE website_id = ? ORDER BY id DESC LIMIT 1", (website_id,)
    ).fetchone()
    return dict(row) if row else None


def upsert_schedule(conn: Any, website_id: int, frequency: str, enabled: bool) -> None:
    """Simpan/perbarui jadwal scan untuk sebuah website."""
    if frequency not in FREQUENCIES:
        frequency = "daily"
    now = utcnow()
    existing = conn.execute(
        "SELECT * FROM schedules WHERE website_id = ? ORDER BY id DESC LIMIT 1", (website_id,)
    ).fetchone()
    next_run = compute_next_run(frequency)
    if existing:
        conn.execute(
            "UPDATE schedules SET frequency = ?, enabled = ?, next_run_at = ?, updated_at = ? WHERE id = ?",
            (frequency, 1 if enabled else 0, next_run if enabled else None, now, existing["id"]),
        )
    else:
        conn.execute(
            "INSERT INTO schedules (website_id, frequency, enabled, next_run_at, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (website_id, frequency, 1 if enabled else 0, next_run if enabled else None, now, now),
        )
    # samakan penanda di tabel websites agar mudah ditampilkan.
    conn.execute(
        "UPDATE websites SET schedule_enabled = ?, schedule_frequency = ?, updated_at = ? WHERE id = ?",
        (1 if enabled else 0, frequency, now, website_id),
    )
    conn.commit()
