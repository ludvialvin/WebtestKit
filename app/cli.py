"""CLI headless Aegira untuk otomasi (mis. CI pipeline).

Contoh:
    python -m app.cli scan https://example.com
    python -m app.cli scan https://example.com --format json --lang id
    python -m app.cli scan https://example.com --checks headers,exposure --output hasil.json
    python -m app.cli migrate --db data/aegira.sqlite3

Perintah ``scan`` menjalankan pemindaian sinkron (tanpa server web) dan
mencetak ringkasan atau laporan JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _default_db() -> str:
    return os.environ.get("AEGIRA_DB") or str(ROOT / "data" / "aegira.sqlite3")


def _ensure_site(conn, url: str) -> int:
    from .scanner.http_utils import normalize_target

    normalized, host = normalize_target(url)
    row = conn.execute("SELECT id FROM websites WHERE url = ?", (normalized,)).fetchone()
    if row:
        return row["id"]
    from .db import utcnow

    cur = conn.execute(
        "INSERT INTO websites (name, url, host, notes, config, status, created_at, updated_at)"
        " VALUES (?, ?, ?, '', '{}', 'idle', ?, ?)",
        (host, normalized, host, utcnow(), utcnow()),
    )
    conn.commit()
    return cur.lastrowid


def cmd_scan(args: argparse.Namespace) -> int:
    from . import bootstrap_db, create_app
    from .db import connect
    from .scanner.engine import run_scan
    from .scanner.registry import get_checks, merge_config

    app = create_app({"DATABASE": args.db, "SCHEDULER_ENABLED": False})
    bootstrap_db(app)
    conn = connect(args.db)
    try:
        website_id = _ensure_site(conn, args.url)
        config = merge_config({})
        if args.checks:
            wanted = {c.strip() for c in args.checks.split(",") if c.strip()}
            known = {c.id for c in get_checks()}
            unknown = wanted - known
            if unknown:
                print(f"Unknown checks: {', '.join(sorted(unknown))}", file=sys.stderr)
                print(f"Available: {', '.join(sorted(known))}", file=sys.stderr)
                return 2
            config["checks"] = {c.id: (c.id in wanted) for c in get_checks()}
        from .db import utcnow

        cur = conn.execute(
            "INSERT INTO scans (website_id, status, config, created_at, trigger) VALUES (?, 'queued', ?, ?, 'cli')",
            (website_id, json.dumps(config), utcnow()),
        )
        conn.commit()
        scan_id = cur.lastrowid
        summary = run_scan(conn, scan_id, args.lang)
        findings = conn.execute(
            "SELECT severity, title, location FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)
        ).fetchall()
        payload = {
            "scan_id": scan_id,
            "website_id": website_id,
            "url": args.url,
            "score": summary["score"],
            "grade": summary["grade"],
            "findings_count": summary["findings"],
            "findings": [dict(f) for f in findings],
        }
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"Report written to {args.output}")
        else:
            print(text)
        return 0
    finally:
        conn.close()


def cmd_migrate(args: argparse.Namespace) -> int:
    from . import bootstrap_db, create_app
    from .db import connect
    from .migrations import current_version

    app = create_app({"DATABASE": args.db, "SCHEDULER_ENABLED": False})
    bootstrap_db(app)
    conn = connect(args.db)
    try:
        print(f"Schema version: {current_version(conn)}")
    finally:
        conn.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="Aegira headless CLI")
    parser.add_argument("--db", default=_default_db(), help="Path to SQLite database")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Run a headless scan against a URL")
    p_scan.add_argument("url")
    p_scan.add_argument("--checks", help="Comma separated check IDs (default: all enabled)")
    p_scan.add_argument("--lang", default="en", help="Output language (en/id)")
    p_scan.add_argument("--output", help="Write JSON report to a file")
    p_scan.add_argument("--format", default="json", choices=["json"], help=argparse.SUPPRESS)
    p_scan.set_defaults(func=cmd_scan)

    p_migrate = sub.add_parser("migrate", help="Show schema migration state")
    p_migrate.set_defaults(func=cmd_migrate)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
