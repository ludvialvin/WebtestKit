"""Basis data komponen rentan lokal (CVE) dan pemeriksaannya.

Basis data berupa JSON statis di ``data/cve_db.json`` (dibuat otomatis berisi
entri contoh bila belum ada). Fokusnya mendeteksi versi komponen yang tampak
dari fingerprint teknologi dan mencocokkannya dengan entri rentan.

Ini BUKAN scanner CVE lengkap — hanya penanda awal untuk komponen yang
terdeteksi dari header/HTML.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

CVE_DB_DEFAULT: list[dict[str, Any]] = [
    {
        "component": "WordPress",
        "pattern": r"WordPress\s*([0-9]+(?:\.[0-9]+)*)",
        "min": "4.0",
        "max": "6.4.2",
        "cve": "CVE-2024-XXXX",
        "severity": "high",
        "note": "WordPress core versions below 6.4.3 had multiple vulnerabilities.",
    },
    {
        "component": "jQuery",
        "pattern": r"jquery[-./]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "min": "1.0",
        "max": "3.5.0",
        "cve": "CVE-2020-11022",
        "severity": "medium",
        "note": "jQuery < 3.5.0 has XSS issues in htmlPrefilter.",
    },
    {
        "component": "AngularJS",
        "pattern": r"angular(?:\.min)?\.js[^0-9]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "min": "1.0",
        "max": "1.8.2",
        "cve": "CVE-2020-7676",
        "severity": "medium",
        "note": "AngularJS < 1.8.2 is end-of-life with known XSS.",
    },
    {
        "component": "Bootstrap",
        "pattern": r"bootstrap[^0-9]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "min": "3.0",
        "max": "3.4.1",
        "cve": "CVE-2019-8331",
        "severity": "medium",
        "note": "Bootstrap < 4 has XSS in tooltip.",
    },
    {
        "component": "Apache",
        "pattern": r"Apache/([0-9]+\.[0-9]+\.[0-9]+)",
        "min": "2.0",
        "max": "2.4.50",
        "cve": "CVE-2021-41773",
        "severity": "high",
        "note": "Apache HTTP Server 2.4.49/2.4.50 had path traversal.",
    },
    {
        "component": "Nginx",
        "pattern": r"nginx/([0-9]+\.[0-9]+\.[0-9]+)",
        "min": "0.5",
        "max": "1.20.1",
        "cve": "CVE-2021-23017",
        "severity": "medium",
        "note": "Nginx before 1.20.1 had DNS resolver off-by-one.",
    },
    {
        "component": "PHP",
        "pattern": r"PHP/([0-9]+\.[0-9]+\.[0-9]+)",
        "min": "5.0",
        "max": "8.1.8",
        "cve": "CVE-2019-11043",
        "severity": "high",
        "note": "PHP-FPM older versions had RCE with certain nginx config.",
    },
]


def db_path(data_dir: str | Path) -> Path:
    return Path(data_dir) / "cve_db.json"


def load_cve_db(data_dir: str | Path) -> list[dict[str, Any]]:
    """Muat basis data CVE lokal; buat dari default bila belum ada."""
    path = db_path(data_dir)
    try:
        if path.exists():
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                return loaded
    except Exception:
        pass
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(CVE_DB_DEFAULT, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass
    return list(CVE_DB_DEFAULT)


def _version_tuple(value: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", value or "")
    return tuple(int(p) for p in parts[:4]) if parts else (0,)


def matches_cve_entry(entry: dict[str, Any], haystack: str) -> tuple[str | None, bool]:
    """Apakah haystack cocok dengan komponen+rentang versi entri.

    Mengembalikan (versi_terdeteksi, rentan).
    """
    match = re.search(entry.get("pattern", ""), haystack, re.I)
    if not match:
        return None, False
    version = match.group(1)
    low = _version_tuple(entry.get("min", "0"))
    high = _version_tuple(entry.get("max", "999"))
    current = _version_tuple(version)
    return version, low <= current <= high


def scan_haystack(haystack: str, data_dir: str | Path) -> list[dict[str, Any]]:
    """Cari semua komponen rentan pada teks (header + HTML)."""
    hits: list[dict[str, Any]] = []
    for entry in load_cve_db(data_dir):
        version, vulnerable = matches_cve_entry(entry, haystack)
        if version and vulnerable:
            hits.append({**entry, "detected_version": version})
    return hits
