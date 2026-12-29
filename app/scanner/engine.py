"""Engine pemindaian: menjalankan check terpilih dan menyimpan hasil ke SQLite."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import traceback
from typing import Any, Callable

from ..constants import CATEGORY_ORDER, grade_for_score
from ..db import utcnow
from .models import CheckOutcome
from .probe import CheckContext, ProbeLimitExceeded
from .registry import get_checks, merge_config

_SCRIPTION_LOCK = threading.Lock()


def _category_ranks() -> dict[str, int]:
    return {cat: i for i, cat in enumerate(CATEGORY_ORDER)}


def run_scan(conn: sqlite3.Connection, scan_id: int, lang: str | None = None) -> dict[str, Any]:
    """Jalankan seluruh check yang aktif untuk satu scan.

    ``lang`` menentukan bahasa teks yang disimpan (judul/deskripsi temuan dan
    ringkasan check). Kunci terjemahannya juga ikut disimpan sehingga hasil
    dapat ditampilkan ulang dalam bahasa lain tanpa memindai ulang.

    Fungsi ini sinkron dan dijalankan di thread background oleh runner.
    Mengembalikan ringkasan hasil (score, grade, jumlah temuan).
    """
    from ..i18n import check_label, normalize_language, render_finding, render_summary
    from ..i18n.catalog import DEFAULT_LANGUAGE

    lang = normalize_language(lang) or DEFAULT_LANGUAGE
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        raise ValueError(f"Scan {scan_id} tidak ditemukan")
    site = conn.execute("SELECT * FROM websites WHERE id = ?", (scan["website_id"],)).fetchone()
    if site is None:
        raise ValueError(
            f"Website {site['website_id'] if 'website_id' in site.keys() else scan['website_id']} tidak ditemukan"
        )

    site_dict = dict(site)
    config = merge_config(scan["config"] or site["config"])
    enabled_ids = [cid for cid, on in (config.get("checks") or {}).items() if on]

    all_specs = get_checks()
    specs = [s for s in all_specs if s.id in enabled_ids]
    specs.sort(key=lambda s: _category_ranks().get(s.category, 99))

    def log(message: str, level: str = "info") -> None:
        _insert_log(conn, scan_id, level, message)

    def write_scan(**fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields)
        conn.execute(f"UPDATE scans SET {cols} WHERE id = ?", [*fields.values(), scan_id])
        conn.commit()

    write_scan(
        status="running",
        started_at=utcnow(),
        checks_total=len(specs),
        checks_done=0,
        progress=2,
        current_check=specs[0].name if specs else None,
    )
    log(f"Pemindaian dimulai untuk {site_dict['url']} ({len(specs)} check aktif)")

    ctx = CheckContext(site_dict, config, log, scan_id=scan_id)

    results: list[dict[str, Any]] = []
    findings_count = 0
    sev_counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}

    try:
        for idx, spec in enumerate(specs):
            ctx.current_check = spec.id
            ctx.findings = []
            started = time.perf_counter()
            write_scan(
                current_check=check_label(spec.id, lang) or spec.name,
                progress=min(99, int(2 + 96 * idx / max(1, len(specs)))),
            )
            log(f"[{idx + 1}/{len(specs)}] {check_label(spec.id, lang) or spec.name} ({spec.category})", "info")
            try:
                outcome: CheckOutcome = spec.func(ctx)
            except ProbeLimitExceeded as exc:
                outcome = CheckOutcome("info", None, f"Dilewati: {exc}", {"reason": str(exc)})
                log(f"Request limit reached during {check_label(spec.id, lang) or spec.name}: {exc}", "warn")
            except Exception as exc:  # check tunggal gagal tidak menghentikan scan
                outcome = CheckOutcome(
                    "error",
                    None,
                    f"Check gagal: {type(exc).__name__}: {exc}",
                    {"traceback": traceback.format_exc()[-2000:]},
                )
                log(f"Check {spec.id} error: {type(exc).__name__}: {exc}", "error")
            duration_ms = int((time.perf_counter() - started) * 1000)

            localized_name = check_label(spec.id, lang) or spec.name
            conn.execute(
                "INSERT INTO check_results (scan_id, check_id, name, category, status, score, summary, details, duration_ms, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    spec.id,
                    localized_name,
                    spec.category,
                    outcome.status,
                    outcome.score,
                    render_summary(outcome, lang) or outcome.summary,
                    json.dumps(outcome.details or {}, ensure_ascii=False, default=str),
                    duration_ms,
                    utcnow(),
                ),
            )
            results.append(
                {
                    "check_id": spec.id,
                    "name": localized_name,
                    "category": spec.category,
                    "status": outcome.status,
                    "score": outcome.score,
                    "weight": spec.weight,
                    "findings": len(ctx.findings),
                }
            )
            for finding in ctx.findings:
                sev_counts[finding.severity] = sev_counts.get(finding.severity, 0) + 1
                findings_count += 1
                rendered = render_finding(finding, lang)
                conn.execute(
                    "INSERT INTO findings (scan_id, website_id, check_id, title, category, severity, confidence, description, evidence, recommendation, location, status, created_at,"
                    " title_key, description_key, recommendation_key, params)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)",
                    (
                        scan_id,
                        site_dict["id"],
                        finding.check_id,
                        rendered["title"],
                        finding.category,
                        finding.severity,
                        finding.confidence,
                        rendered["description"],
                        finding.evidence,
                        rendered["recommendation"],
                        finding.location,
                        utcnow(),
                        rendered["title_key"],
                        rendered["description_key"],
                        rendered["recommendation_key"],
                        json.dumps(rendered["params"], ensure_ascii=False, default=str),
                    ),
                )
            conn.execute(
                "UPDATE scans SET checks_done = ?, findings_count = ? WHERE id = ?",
                (idx + 1, findings_count, scan_id),
            )
            conn.commit()

        score, grade = compute_score(results)
        write_scan(
            status="done",
            finished_at=utcnow(),
            progress=100,
            current_check=None,
            score=score,
            grade=grade,
            checks_done=len(specs),
            findings_count=findings_count,
            critical_count=sev_counts.get("critical", 0),
            high_count=sev_counts.get("high", 0),
            medium_count=sev_counts.get("medium", 0),
            low_count=sev_counts.get("low", 0),
            info_count=sev_counts.get("info", 0),
        )
        conn.execute(
            "UPDATE websites SET status = 'idle', last_scan_at = ?, last_score = ?, updated_at = ? WHERE id = ?",
            (utcnow(), score, utcnow(), site_dict["id"]),
        )
        conn.commit()
        log(f"Pemindaian selesai: skor {score}, grade {grade}, {findings_count} temuan", "info")
        # Kirim notifikasi (email/webhook) bila ada temuan memenuhi ambang.
        try:
            from .. import notifications

            scan_row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            finding_rows = conn.execute(
                "SELECT severity, title, location FROM findings WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            notifications.dispatch_async(
                conn_factory=lambda path: sqlite3.connect(path, timeout=30.0),
                db_path=conn.execute("PRAGMA database_list").fetchone()[2],
                website_id=site_dict["id"],
                scan=dict(scan_row) if scan_row else {"id": scan_id, "score": score, "grade": grade},
                findings=[dict(f) for f in finding_rows],
                log=log,
            )
        except Exception as exc:  # notifikasi tidak boleh menggagalkan scan
            log(f"notification error: {exc}", "warn")
        return {"scan_id": scan_id, "score": score, "grade": grade, "findings": findings_count}
    except Exception as exc:
        conn.rollback()
        conn.execute(
            "UPDATE scans SET status = 'failed', error = ?, finished_at = ?, current_check = NULL WHERE id = ?",
            (f"{type(exc).__name__}: {exc}", utcnow(), scan_id),
        )
        conn.execute(
            "UPDATE websites SET status = 'idle', updated_at = ? WHERE id = ?",
            (utcnow(), site_dict["id"]),
        )
        conn.commit()
        _insert_log(
            conn, scan_id, "error", f"Pemindaian gagal: {type(exc).__name__}: {exc}\n{traceback.format_exc()[-1500:]}"
        )
        raise


def _insert_log(conn: sqlite3.Connection, scan_id: int, level: str, message: str) -> None:
    conn.execute(
        "INSERT INTO scan_logs (scan_id, ts, level, message) VALUES (?, ?, ?, ?)",
        (scan_id, utcnow(), level, message[:4000]),
    )
    conn.commit()


def compute_score(results: list[dict[str, Any]]) -> tuple[float, str]:
    """Hitung skor 0-100 tertimbang dari check yang memiliki skor."""
    total_weight = 0.0
    total = 0.0
    for r in results:
        if r.get("score") is None:
            continue
        w = float(r.get("weight") or 1.0)
        total_weight += w
        total += float(r["score"]) * w
    if total_weight <= 0:
        score = 0.0
    else:
        score = round(total / total_weight, 1)
    score = max(0.0, min(100.0, score))
    return score, grade_for_score(score) or "F"


class ScanRunner:
    """Menjalankan scan di worker thread dengan antrean prioritas & konkurensi global.

    Arsitektur:
    - ``submit(scan_id, lang, priority)`` memasukkan job ke antrean di memori.
    - Sebuah *dispatcher* thread mengambil job berprioritas tertinggi selama
      jumlah scan aktif < ``max_concurrency`` (dapat dikonfigurasi), lalu
      memulai worker thread untuk tiap job.
    - Setiap scan membuka koneksi SQLite sendiri (aman lintas thread).

    evolusi ke arah worker terpisah (RQ/Celery) dapat dilakukan dengan
    mengganti ``submit``/``_dispatch_loop`` tanpa mengubah ``run_scan``.
    """

    def __init__(
        self,
        db_path: str,
        db_factory: Callable[[str], sqlite3.Connection],
        max_concurrency: int = 4,
    ):
        import heapq

        self.db_path = db_path
        self.db_factory = db_factory
        self.max_concurrency = max(1, int(max_concurrency))
        self._heap: list[tuple[int, int, str | None]] = []
        self._pending: dict[int, tuple[int, int]] = {}
        self._active: dict[int, threading.Thread] = {}
        self._lock = threading.Lock()
        self._cv = threading.Condition(self._lock)
        self._dispatcher: threading.Thread | None = None
        self._seq = 0
        self._heapq = heapq

    def _ensure_dispatcher(self) -> None:
        if self._dispatcher is None or not self._dispatcher.is_alive():
            self._dispatcher = threading.Thread(target=self._dispatch_loop, name="scan-dispatcher", daemon=True)
            self._dispatcher.start()

    def submit(self, scan_id: int, lang: str | None = None, priority: int = 0) -> None:
        """Masukkan scan ke antrean; ``priority`` lebih rendah berarti lebih dulu."""
        with self._lock:
            self._seq += 1
            self._heapq.heappush(self._heap, (int(priority), self._seq, (scan_id, lang)))
            self._pending[scan_id] = (int(priority), self._seq)
            self._ensure_dispatcher()
            self._cv.notify()

    def _dispatch_loop(self) -> None:
        while True:
            with self._lock:
                while not self._heap or len(self._active) >= self.max_concurrency:
                    self._cv.wait(timeout=5)
                if not self._heap:
                    continue
                _, _, item = self._heapq.heappop(self._heap)
                scan_id, lang = item
                self._pending.pop(scan_id, None)
                thread = threading.Thread(
                    target=self._worker, args=(scan_id, lang), name=f"scan-{scan_id}", daemon=True
                )
                self._active[scan_id] = thread
                thread.start()

    def _worker(self, scan_id: int, lang: str | None = None) -> None:
        conn = self.db_factory(self.db_path)
        try:
            run_scan(conn, scan_id, lang)
        except Exception:
            # run_scan sudah menandai status failed
            pass
        finally:
            conn.close()
            with self._lock:
                self._active.pop(scan_id, None)
                self._cv.notify_all()

    def is_running(self, scan_id: int) -> bool:
        with self._lock:
            thread = self._active.get(scan_id)
            return bool(thread and thread.is_alive())

    def queued_count(self) -> int:
        with self._lock:
            return len(self._heap)

    def active_count(self) -> int:
        with self._lock:
            return len(self._active)

    def mark_orphans(self) -> int:
        """Tandai scan yang 'running'/'queued' saat proses mati sebagai failed."""
        conn = self.db_factory(self.db_path)
        try:
            cur = conn.execute(
                "UPDATE scans SET status = 'failed', error = COALESCE(error, 'Proses terhenti sebelum selesai'), finished_at = ?"
                " WHERE status IN ('running', 'queued')",
                (utcnow(),),
            )
            conn.execute("UPDATE websites SET status = 'idle'")
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()
