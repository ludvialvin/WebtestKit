"""Uji beban ringan: pastikan progres scan akurat pada banyak target.

Menggunakan ``MockProbe`` agar deterministik, tetapi tetap menjalankan
``run_scan`` penuh (tulis DB, hitung skor, commit) untuk beberapa website
secara berurutan lalu memeriksa bahwa tiap scan mencapai checks_done ==
checks_total dan progress 100.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scanner_fixtures import FakeResponse  # noqa: E402


def test_scan_progress_accurate_across_many_targets(app, monkeypatch):
    from app.db import connect
    from app.scanner import engine
    from app.scanner.probe import CheckContext

    # Siapkan 6 website dengan 3 check ringan yang semuanya lulus cepat.
    conn = connect(app.config["DATABASE"])
    ids = []
    # Hanya 3 check yang diaktifkan: check lain harus dinonaktifkan eksplisit
    # karena merge_config memakai default aktif untuk check yang tidak disebut.
    from app.scanner import get_checks

    active = {"http_reachability", "https_enforcement", "tech_fingerprint"}
    config = {
        "timeout": 2,
        "max_requests": 10,
        "ports": [1],
        "checks": {c.id: (c.id in active) for c in get_checks()},
    }
    for i in range(6):
        cur = conn.execute(
            "INSERT INTO websites (name, url, host, config, status, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, 'idle', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
            (f"Load {i}", f"https://load{i}.example/", f"load{i}.example", json.dumps(config)),
        )
        ids.append(cur.lastrowid)
    conn.commit()
    conn.close()

    # Ganti HttpProbe dengan mock yang selalu mengembalikan 200 cepat.
    class FastProbe:
        def __init__(self, *a, **k):
            self.count = 0

        def request(self, method, url, **kwargs):
            self.count += 1
            return FakeResponse(200, "<html><title>t</title></html>", {"Content-Type": "text/html", "Server": "nginx"})

        get = head = options = post = request

    monkeypatch.setattr(engine, "CheckContext", CheckContext)
    monkeypatch.setattr("app.scanner.probe.HttpProbe", FastProbe)

    started = time.perf_counter()
    scan_ids = []
    conn = connect(app.config["DATABASE"])
    for wid in ids:
        cur = conn.execute(
            "INSERT INTO scans (website_id, status, config, created_at) VALUES (?, 'queued', ?, '2024-01-01T00:00:00Z')",
            (wid, json.dumps(config)),
        )
        scan_ids.append(cur.lastrowid)
    conn.commit()
    for sid in scan_ids:
        engine.run_scan(conn, sid)
    elapsed = time.perf_counter() - started

    rows = conn.execute("SELECT * FROM scans WHERE id IN (%s)" % ",".join("?" for _ in scan_ids), scan_ids).fetchall()
    conn.close()
    assert len(rows) == len(ids)
    for row in rows:
        assert row["status"] == "done"
        assert row["progress"] == 100
        assert row["checks_done"] == row["checks_total"] == 3
    # semuanya cepat (< 10 detik) untuk 6 target × 3 check dengan mock
    assert elapsed < 10, f"terlalu lambat: {elapsed:.2f}s"
