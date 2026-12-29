"""Query statistik untuk dashboard dan halaman detail."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from .constants import (
    CATEGORY_META,
    CATEGORY_ORDER,
    SEVERITY_META,
    SEVERITY_ORDER,
    grade_for_score,
)
from .i18n import check_label, translate


def localize_check_name(row: dict[str, Any]) -> str:
    """Nama check mengikuti bahasa aktif (fallback ke nilai tersimpan)."""
    check_id = row.get("check_id") or ""
    if check_id:
        localized = check_label(check_id)
        if localized and not localized.startswith("check."):
            return localized
    return row.get("name") or ""


def localize_finding(row: dict[str, Any]) -> dict[str, Any]:
    """Render ulang judul/deskripsi/rekomendasi temuan dari kunci terjemahan.

    Hasil scan menyimpan kunci + parameter, sehingga tampilan dapat mengikuti
    bahasa aktif tanpa memindai ulang. Bila kunci tidak tersedia (data lama),
    teks tersimpan dipertahankan.
    """
    params = _safe_details(row.get("params"))
    for field, key_field in (
        ("title", "title_key"),
        ("description", "description_key"),
        ("recommendation", "recommendation_key"),
    ):
        key = (row.get(key_field) or "").strip()
        if not key:
            continue
        rendered = translate(key, **params) if params else translate(key)
        if rendered and rendered != key:
            row[field] = rendered
    return row


def _safe_details(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def latest_scan_ids(conn: sqlite3.Connection, website_id: int | None = None) -> list[int]:
    sql = (
        "SELECT MAX(id) AS id FROM scans WHERE status = 'done'"
        + (" AND website_id = ?" if website_id is not None else "")
        + " GROUP BY website_id"
    )
    params: tuple[Any, ...] = (website_id,) if website_id is not None else ()
    rows = conn.execute(sql, params).fetchall()
    return [r["id"] for r in rows if r["id"] is not None]


def dashboard_stats(conn: sqlite3.Connection) -> dict[str, Any]:
    stats: dict[str, Any] = {}
    stats["website_count"] = conn.execute("SELECT COUNT(*) AS c FROM websites").fetchone()["c"]
    stats["scan_count"] = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"]
    stats["done_count"] = conn.execute("SELECT COUNT(*) AS c FROM scans WHERE status='done'").fetchone()["c"]
    stats["running_count"] = conn.execute(
        "SELECT COUNT(*) AS c FROM scans WHERE status IN ('queued','running')"
    ).fetchone()["c"]

    latest_ids = latest_scan_ids(conn)
    sev_counts = {s: 0 for s in SEVERITY_ORDER}
    check_status_counts = {s: 0 for s in ("pass", "warn", "fail", "info", "error")}
    category_scores: dict[str, list[float]] = {c: [] for c in CATEGORY_ORDER}
    total_open = 0

    if latest_ids:
        placeholders = ",".join("?" for _ in latest_ids)
        rows = conn.execute(
            f"SELECT severity, COUNT(*) AS c FROM findings WHERE scan_id IN ({placeholders}) AND status != 'false_positive' GROUP BY severity",
            latest_ids,
        ).fetchall()
        for r in rows:
            sev_counts[r["severity"]] = r["c"]
            if r["severity"] != "info":
                total_open += r["c"]

        rows = conn.execute(
            f"SELECT status, COUNT(*) AS c FROM check_results WHERE scan_id IN ({placeholders}) GROUP BY status",
            latest_ids,
        ).fetchall()
        for r in rows:
            check_status_counts[r["status"]] = r["c"]

        rows = conn.execute(
            f"SELECT category, score FROM check_results WHERE scan_id IN ({placeholders}) AND score IS NOT NULL",
            latest_ids,
        ).fetchall()
        for r in rows:
            if r["category"] in category_scores:
                category_scores[r["category"]].append(float(r["score"]))

    stats["severity_counts"] = sev_counts
    stats["check_status_counts"] = check_status_counts
    stats["total_findings_risk"] = total_open

    stats["category_avg"] = {
        cat: (round(sum(vals) / len(vals), 1) if vals else None) for cat, vals in category_scores.items()
    }

    scores = conn.execute("SELECT last_score FROM websites WHERE last_score IS NOT NULL").fetchall()
    if scores:
        values = [float(r["last_score"]) for r in scores]
        stats["avg_score"] = round(sum(values) / len(values), 1)
    else:
        stats["avg_score"] = None
    stats["avg_grade"] = grade_for_score(stats["avg_score"]) if stats["avg_score"] is not None else None

    # Tren skor 14 pemindaian selesai terakhir
    trend_rows = conn.execute(
        "SELECT s.id, s.website_id, s.score, s.finished_at, s.findings_count, w.name AS website_name"
        " FROM scans s JOIN websites w ON w.id = s.website_id"
        " WHERE s.status='done' AND s.score IS NOT NULL"
        " ORDER BY s.id DESC LIMIT 14"
    ).fetchall()
    trend = [dict(r) for r in reversed(trend_rows)]
    stats["trend"] = trend

    # Website paling berisiko (berdasarkan temuan pada scan terakhir)
    sites = conn.execute(
        "SELECT w.*, (SELECT MAX(id) FROM scans s WHERE s.website_id = w.id AND s.status='done') AS latest_scan"
        " FROM websites w ORDER BY w.last_score IS NULL, w.last_score ASC"
    ).fetchall()
    risk_list: list[dict[str, Any]] = []
    for site in sites:
        item = dict(site)
        if site["latest_scan"]:
            counts = conn.execute(
                "SELECT severity, COUNT(*) AS c FROM findings WHERE scan_id = ? AND status != 'false_positive' GROUP BY severity",
                (site["latest_scan"],),
            ).fetchall()
            sev = {s: 0 for s in SEVERITY_ORDER}
            for c in counts:
                sev[c["severity"]] = c["c"]
            item["severity_counts"] = sev
            item["risk_count"] = sum(v for k, v in sev.items() if k != "info")
        else:
            item["severity_counts"] = {s: 0 for s in SEVERITY_ORDER}
            item["risk_count"] = 0
        risk_list.append(item)
    stats["risk_sites"] = risk_list[:6]

    recent = conn.execute(
        "SELECT s.*, w.name AS website_name, w.url AS website_url FROM scans s"
        " JOIN websites w ON w.id = s.website_id ORDER BY s.id DESC LIMIT 8"
    ).fetchall()
    stats["recent_scans"] = [dict(r) for r in recent]

    # Kategori check untuk tampilan ringkas
    stats["category_meta"] = CATEGORY_META
    stats["severity_meta"] = SEVERITY_META
    return stats


def website_list(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT w.*,
            (SELECT MAX(id) FROM scans s WHERE s.website_id = w.id) AS latest_scan_id,
            (SELECT status FROM scans s WHERE s.website_id = w.id ORDER BY s.id DESC LIMIT 1) AS latest_scan_status,
            (SELECT COUNT(*) FROM findings f WHERE f.website_id = w.id AND f.status != 'false_positive'
                AND f.severity != 'info'
                AND f.scan_id = (SELECT MAX(id) FROM scans s2 WHERE s2.website_id = w.id AND s2.status='done')) AS risk_count
        FROM websites w
        ORDER BY w.pinned DESC, w.created_at DESC, w.id DESC
        """
    ).fetchall()
    return [dict(r) for r in rows]


def website_detail(conn: sqlite3.Connection, website_id: int) -> dict[str, Any] | None:
    site = conn.execute("SELECT * FROM websites WHERE id = ?", (website_id,)).fetchone()
    if site is None:
        return None
    data = dict(site)
    scans = conn.execute("SELECT * FROM scans WHERE website_id = ? ORDER BY id DESC LIMIT 20", (website_id,)).fetchall()
    data["scans"] = [dict(s) for s in scans]
    latest = next((s for s in data["scans"] if s["status"] == "done"), None)
    data["latest_done_scan"] = latest
    if latest:
        checks = conn.execute("SELECT * FROM check_results WHERE scan_id = ? ORDER BY id", (latest["id"],)).fetchall()
        data["checks"] = []
        for c in checks:
            item = dict(c)
            item["name"] = localize_check_name(item)
            data["checks"].append(item)
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY"
            " CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id",
            (latest["id"],),
        ).fetchall()
        data["findings"] = [localize_finding(dict(f)) for f in findings]
        data["findings_count"] = len(data["findings"])
    else:
        data["checks"] = []
        data["findings"] = []
        data["findings_count"] = 0
    return data


def scan_detail(conn: sqlite3.Connection, scan_id: int) -> dict[str, Any] | None:
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return None
    data = dict(scan)
    site = conn.execute("SELECT * FROM websites WHERE id = ?", (scan["website_id"],)).fetchone()
    data["website"] = dict(site) if site else None
    checks = conn.execute("SELECT * FROM check_results WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
    data["checks"] = [dict(c) for c in checks]
    for c in data["checks"]:
        c["details_parsed"] = _safe_details(c.get("details"))
        c["name"] = localize_check_name(c)
    findings = conn.execute(
        "SELECT * FROM findings WHERE scan_id = ? ORDER BY"
        " CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id",
        (scan_id,),
    ).fetchall()
    data["findings"] = [localize_finding(dict(f)) for f in findings]
    logs = conn.execute("SELECT * FROM scan_logs WHERE scan_id = ? ORDER BY id DESC LIMIT 200", (scan_id,)).fetchall()
    data["logs"] = [dict(l) for l in reversed(logs)]
    return data


def active_scan_for_website(conn: sqlite3.Connection, website_id: int) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM scans WHERE website_id = ? AND status IN ('queued','running') ORDER BY id DESC LIMIT 1",
        (website_id,),
    ).fetchone()
    return dict(row) if row else None


# ---------------------------------------------------------------------------
# Perbandingan antar scan
# ---------------------------------------------------------------------------
def finding_fingerprint(row: dict[str, Any]) -> str:
    """Kunci stabil sebuah temuan untuk pembandingan antar scan.

    Menggunakan ``check_id`` + ``title_key`` + ``location``; bila kunci
    terjemahan kosong (data lama), fallback ke judul + kategori.
    """
    title_key = (row.get("title_key") or "").strip()
    if title_key:
        base = title_key
    else:
        base = (row.get("title") or "").strip().lower()
    location = (row.get("location") or "").strip().lower()
    return f"{row.get('check_id', '')}|{base}|{location}"


def _findings_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM findings WHERE scan_id = ? AND status != 'false_positive'", (scan_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def compare_scans(conn: sqlite3.Connection, current_scan_id: int, previous_scan_id: int) -> dict[str, Any]:
    """Bandingkan dua scan: temuan baru, tetap ada, dan sudah hilang."""
    current = _findings_for_scan(conn, current_scan_id)
    previous = _findings_for_scan(conn, previous_scan_id)
    cur_map = {finding_fingerprint(f): f for f in current}
    prev_map = {finding_fingerprint(f): f for f in previous}

    new_keys = [k for k in cur_map if k not in prev_map]
    persisting_keys = [k for k in cur_map if k in prev_map]
    fixed_keys = [k for k in prev_map if k not in cur_map]

    def sort_keys(keys, mapping):
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return sorted(keys, key=lambda k: (order.get(mapping[k].get("severity"), 5), k))

    return {
        "previous_scan_id": previous_scan_id,
        "current_scan_id": current_scan_id,
        "new": [localize_finding(cur_map[k]) for k in sort_keys(new_keys, cur_map)],
        "persisting": [localize_finding(cur_map[k]) for k in sort_keys(persisting_keys, cur_map)],
        "fixed": [localize_finding(prev_map[k]) for k in sort_keys(fixed_keys, prev_map)],
        "counts": {
            "new": len(new_keys),
            "persisting": len(persisting_keys),
            "fixed": len(fixed_keys),
        },
    }


def labels_for_scan(conn: sqlite3.Connection, scan_id: int) -> dict[str, list[dict[str, str]]]:
    """Tanda status tiap temuan pada scan: new / persisting / fixed."""
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return {}
    previous = conn.execute(
        "SELECT id FROM scans WHERE website_id = ? AND status = 'done' AND id < ? ORDER BY id DESC LIMIT 1",
        (scan["website_id"], scan_id),
    ).fetchone()
    if previous is None:
        return {}
    diff = compare_scans(conn, scan_id, previous["id"])
    labels: dict[str, list[dict[str, str]]] = {}
    for key, bucket in (("new", diff["new"]), ("persisting", diff["persisting"])):
        for item in bucket:
            labels.setdefault(finding_fingerprint(item), []).append({"key": key, "label": key})
    return labels


def previous_done_scan(conn: sqlite3.Connection, scan_id: int) -> int | None:
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return None
    row = conn.execute(
        "SELECT id FROM scans WHERE website_id = ? AND status = 'done' AND id < ? ORDER BY id DESC LIMIT 1",
        (scan["website_id"], scan_id),
    ).fetchone()
    return row["id"] if row else None


def findings_heatmap(conn: sqlite3.Connection, limit_scans: int = 12) -> dict[str, Any]:
    """Matriks jumlah temuan per kategori × scan (untuk heatmap).

    Mengembalikan ``{categories: [...], scans: [{id, label, cell: [..]}], max}``.
    """
    rows = conn.execute(
        "SELECT s.id AS scan_id, s.finished_at, w.name AS website_name, f.category, COUNT(*) AS c"
        " FROM findings f JOIN scans s ON s.id = f.scan_id JOIN websites w ON w.id = s.website_id"
        " WHERE s.status = 'done' AND f.status != 'false_positive' AND f.severity != 'info'"
        " GROUP BY s.id, f.category ORDER BY s.id DESC LIMIT ?",
        (limit_scans * 8,),
    ).fetchall()
    # kumpulkan scan unik (maks `limit_scans`) dalam urutan kronologis
    by_scan: dict[int, dict[str, Any]] = {}
    for row in rows:
        scan_id = row["scan_id"]
        entry = by_scan.setdefault(
            scan_id,
            {
                "id": scan_id,
                "label": f"#{scan_id}",
                "website": row["website_name"],
                "values": {},
            },
        )
        entry["values"][row["category"]] = row["c"]

    ordered = sorted(by_scan.values(), key=lambda e: e["id"])[-limit_scans:]
    categories = list(CATEGORY_ORDER)
    cells = []
    max_value = 1
    for entry in ordered:
        values = [int(entry["values"].get(cat, 0)) for cat in categories]
        max_value = max(max_value, max(values) if values else 0)
        cells.append({"id": entry["id"], "label": entry["label"], "website": entry["website"], "values": values})
    return {"categories": categories, "scans": cells, "max": max_value}


def score_trend_by_website(conn: sqlite3.Connection, limit_per_site: int = 10) -> list[dict[str, Any]]:
    """Tren skor tiap website (beberapa scan terakhir) untuk grafik multi-garis."""
    sites = conn.execute("SELECT id, name FROM websites ORDER BY pinned DESC, id").fetchall()
    series: list[dict[str, Any]] = []
    for site in sites:
        rows = conn.execute(
            "SELECT id, score FROM scans WHERE website_id = ? AND status = 'done' AND score IS NOT NULL"
            " ORDER BY id DESC LIMIT ?",
            (site["id"], limit_per_site),
        ).fetchall()
        if not rows:
            continue
        points = [{"id": r["id"], "score": r["score"]} for r in reversed(rows)]
        series.append({"id": site["id"], "name": site["name"], "points": points})
    return series
