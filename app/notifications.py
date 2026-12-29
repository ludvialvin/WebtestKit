"""Notifikasi hasil scan (email + webhook Slack/Discord).

Setiap website dapat memiliki beberapa kanal notifikasi yang disimpan pada
tabel ``notifications``. Saat scan selesai, pengirim memeriksa apakah ada
temuan pada/lampau ambang keparahan (``min_severity``) lalu mengirim pesan.

Pengiriman bersifat *best effort*: kegagalan jaringan dicatat ke log dan
tidak pernah menggagalkan proses pemindaian. Semua kabar keluar memakai
thread daemon agar pemindaian tidak tertahan menunggu SMTP.
"""

from __future__ import annotations

import json
import smtplib
import threading
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
NOTIFY_TYPES = ("email", "slack", "discord", "webhook")
DEFAULT_MIN_SEVERITY = "critical"


def severity_meets(finding_severity: str, threshold: str) -> bool:
    """Apakah keparahan temuan memenuhi/lampaui ambang notifikasi."""
    return SEVERITY_RANK.get(finding_severity, 5) <= SEVERITY_RANK.get(threshold, 0)


def count_notifiable(findings: list[dict[str, Any]], threshold: str) -> int:
    return sum(1 for f in findings if severity_meets(f.get("severity", "info"), threshold))


# ---------------------------------------------------------------------------
# Formatter pesan
# ---------------------------------------------------------------------------
def format_plain(site: dict[str, Any], scan: dict[str, Any], findings: list[dict[str, Any]], threshold: str) -> str:
    relevant = [f for f in findings if severity_meets(f.get("severity", "info"), threshold)]
    lines = [
        f"Aegira scan report — {site.get('name', '-')}",
        f"URL: {site.get('url', '-')}",
        f"Scan: #{scan.get('id')}  Score: {scan.get('score')} (Grade {scan.get('grade') or '-'})",
        f"Findings at or above '{threshold}': {len(relevant)}",
        "",
    ]
    for f in relevant[:20]:
        lines.append(f"- [{f.get('severity', '').upper()}] {f.get('title', '')}")
        if f.get("location"):
            lines.append(f"  {f['location']}")
    if len(relevant) > 20:
        lines.append(f"... and {len(relevant) - 20} more")
    return "\n".join(lines)


def format_slack(
    site: dict[str, Any], scan: dict[str, Any], findings: list[dict[str, Any]], threshold: str
) -> dict[str, Any]:
    relevant = [f for f in findings if severity_meets(f.get("severity", "info"), threshold)]
    text = (
        f":shield: *Aegira* — {site.get('name')} scan #{scan.get('id')} finished. "
        f"Score {scan.get('score')} (grade {scan.get('grade') or '-'}). "
        f"{len(relevant)} finding(s) at/above {threshold}."
    )
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]
    for f in relevant[:10]:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*[{str(f.get('severity', '')).upper()}]* {f.get('title', '')}\n{f.get('location', '')}",
                },
            }
        )
    return {"text": text, "blocks": blocks}


def format_discord(
    site: dict[str, Any], scan: dict[str, Any], findings: list[dict[str, Any]], threshold: str
) -> dict[str, Any]:
    relevant = [f for f in findings if severity_meets(f.get("severity", "info"), threshold)]
    color = {"critical": 0xEF4444, "high": 0xF97316, "medium": 0xF59E0B, "low": 0x38BDF8, "info": 0x94A3B8}.get(
        threshold, 0xEF4444
    )
    fields = [
        {"name": "Target", "value": str(site.get("url", "-"))[:1000], "inline": False},
        {"name": "Score", "value": f"{scan.get('score')} ({scan.get('grade') or '-'})", "inline": True},
        {"name": f"Findings ≥ {threshold}", "value": str(len(relevant)), "inline": True},
    ]
    for f in relevant[:10]:
        fields.append(
            {
                "name": f"[{str(f.get('severity', '')).upper()}] {f.get('title', '')}",
                "value": str(f.get("location") or "-")[:1000],
                "inline": False,
            }
        )
    return {
        "embeds": [
            {
                "title": f"Aegira scan #{scan.get('id')} — {site.get('name', '')}",
                "color": color,
                "fields": fields,
                "footer": {"text": "Aegira Security Assessment"},
            }
        ]
    }


# ---------------------------------------------------------------------------
# Pengangkut (transport)
# ---------------------------------------------------------------------------
def send_slack(webhook_url: str, payload: dict[str, Any], timeout: float = 8.0) -> bool:
    return _post_json(webhook_url, payload, timeout)


def send_discord(webhook_url: str, payload: dict[str, Any], timeout: float = 8.0) -> bool:
    return _post_json(webhook_url, payload, timeout)


def _post_json(url: str, payload: dict[str, Any], timeout: float) -> bool:
    if not url or not url.startswith(("http://", "https://")):
        return False
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError, ValueError):
        return False


def send_email(target: str, subject: str, body: str, smtp_config: dict[str, Any] | None = None) -> bool:
    """Kirim email plain via SMTP (konfigurasi dari settings/env)."""
    cfg = smtp_config or {}
    host = cfg.get("host") or ""
    if not host or "@" not in target:
        return False
    port = int(cfg.get("port") or 587)
    sender = cfg.get("sender") or cfg.get("username") or "aegira@localhost"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = target
    msg.set_content(body)
    try:
        if cfg.get("ssl"):
            with smtplib.SMTP_SSL(host, port, timeout=10) as smtp:
                if cfg.get("username"):
                    smtp.login(cfg["username"], cfg.get("password", ""))
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10) as smtp:
                if cfg.get("starttls", True):
                    smtp.starttls()
                if cfg.get("username"):
                    smtp.login(cfg["username"], cfg.get("password", ""))
                smtp.send_message(msg)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Orkestrasi
# ---------------------------------------------------------------------------
def dispatch(conn: Any, website_id: int, scan: dict[str, Any], findings: list[dict[str, Any]], log: Any = None) -> int:
    """Kirim notifikasi untuk scan yang baru selesai. Kembalikan jumlah terkirim."""
    site_row = conn.execute("SELECT * FROM websites WHERE id = ?", (website_id,)).fetchone()
    if site_row is None:
        return 0
    site = dict(site_row)
    channels = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM notifications WHERE website_id = ? AND enabled = 1", (website_id,)
        ).fetchall()
    ]
    sent = 0
    for channel in channels:
        threshold = channel.get("min_severity") or DEFAULT_MIN_SEVERITY
        if count_notifiable(findings, threshold) == 0:
            continue
        kind = channel.get("type")
        target = channel.get("target") or ""
        ok = False
        if kind == "slack":
            ok = send_slack(target, format_slack(site, scan, findings, threshold))
        elif kind == "discord":
            ok = send_discord(target, format_discord(site, scan, findings, threshold))
        elif kind == "email":
            body = format_plain(site, scan, findings, threshold)
            smtp_cfg = get_smtp_settings(conn)
            ok = send_email(target, f"[Aegira] {site.get('name')} scan #{scan.get('id')} findings", body, smtp_cfg)
        elif kind == "webhook":
            ok = _post_json(target, {"site": site, "scan": scan, "findings": findings}, 8.0)
        if ok:
            sent += 1
        if log:
            log(f"notification {kind}: {'sent' if ok else 'failed'}", "info" if ok else "warn")
    return sent


def dispatch_async(
    conn_factory: Any,
    db_path: str,
    website_id: int,
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    log: Any = None,
) -> None:
    """Jalankan dispatch di thread daemon agar scan tidak tertahan."""

    def _run() -> None:
        try:
            conn = conn_factory(db_path)
            try:
                dispatch(conn, website_id, scan, findings, log)
            finally:
                conn.close()
        except Exception:
            pass

    threading.Thread(target=_run, name="aegira-notify", daemon=True).start()


def get_smtp_settings(conn: Any) -> dict[str, Any]:
    """Ambil konfigurasi SMTP dari tabel settings (kunci smtp_host, smtp_port, ...)."""
    import os

    rows = conn.execute("SELECT key, value FROM settings WHERE key LIKE 'smtp_%'").fetchall()
    data = {r["key"]: r["value"] for r in rows if r["value"] is not None}
    return {
        "host": data.get("smtp_host") or os.environ.get("SMTP_HOST", ""),
        "port": data.get("smtp_port") or os.environ.get("SMTP_PORT", "587"),
        "username": data.get("smtp_username") or os.environ.get("SMTP_USERNAME", ""),
        "password": data.get("smtp_password") or os.environ.get("SMTP_PASSWORD", ""),
        "sender": data.get("smtp_sender") or os.environ.get("SMTP_SENDER", ""),
        "starttls": (data.get("smtp_tls") or "1") not in ("0", "false", "False"),
        "ssl": (data.get("smtp_ssl") or "0") in ("1", "true", "True"),
    }
