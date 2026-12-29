"""Route manajemen notifikasi (email/webhook) per website."""

from __future__ import annotations

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

from .auth import audit, csrf_protect, permission_required
from .constants import SEVERITY_ORDER
from .db import get_db, utcnow
from .i18n import translate as t
from .notifications import DEFAULT_MIN_SEVERITY, NOTIFY_TYPES, SEVERITY_RANK

notifications_bp = Blueprint("notifications", __name__, url_prefix="/websites/<int:website_id>/notifications")


def _site_or_404(conn, website_id):
    site = conn.execute("SELECT * FROM websites WHERE id = ?", (website_id,)).fetchone()
    if site is None:
        abort(404)
    return dict(site)


@notifications_bp.get("")
@permission_required("view")
def index(website_id: int):
    conn = get_db()
    site = _site_or_404(conn, website_id)
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM notifications WHERE website_id = ? ORDER BY id DESC", (website_id,)
        ).fetchall()
    ]
    return render_template(
        "notifications.html",
        site=site,
        rows=rows,
        notify_types=NOTIFY_TYPES,
        severities=SEVERITY_ORDER,
        active_page="websites",
    )


@notifications_bp.post("/add")
@permission_required("edit")
@csrf_protect
def add(website_id: int):
    conn = get_db()
    _site_or_404(conn, website_id)
    kind = request.form.get("type") or "webhook"
    target = (request.form.get("target") or "").strip()
    severity = request.form.get("min_severity") or DEFAULT_MIN_SEVERITY
    if kind not in NOTIFY_TYPES or not target:
        flash(t("notifications.error_invalid"), "error")
        return redirect(url_for("notifications.index", website_id=website_id))
    if severity not in SEVERITY_RANK:
        severity = DEFAULT_MIN_SEVERITY
    if kind in ("slack", "discord", "webhook") and not target.startswith(("http://", "https://")):
        flash(t("notifications.error_url"), "error")
        return redirect(url_for("notifications.index", website_id=website_id))
    if kind == "email" and "@" not in target:
        flash(t("notifications.error_email"), "error")
        return redirect(url_for("notifications.index", website_id=website_id))
    conn.execute(
        "INSERT INTO notifications (website_id, type, target, enabled, min_severity, created_at) VALUES (?, ?, ?, 1, ?, ?)",
        (website_id, kind, target[:500], severity, utcnow()),
    )
    conn.commit()
    audit("notification.add", f"website_id={website_id} type={kind}")
    flash(t("notifications.added"), "success")
    return redirect(url_for("notifications.index", website_id=website_id))


@notifications_bp.post("/<int:notification_id>/toggle")
@permission_required("edit")
@csrf_protect
def toggle(website_id: int, notification_id: int):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM notifications WHERE id = ? AND website_id = ?", (notification_id, website_id)
    ).fetchone()
    if row is None:
        abort(404)
    new_value = 0 if row["enabled"] else 1
    conn.execute("UPDATE notifications SET enabled = ? WHERE id = ?", (new_value, notification_id))
    conn.commit()
    audit("notification.toggle", f"id={notification_id} enabled={new_value}")
    return redirect(url_for("notifications.index", website_id=website_id))


@notifications_bp.post("/<int:notification_id>/delete")
@permission_required("edit")
@csrf_protect
def delete(website_id: int, notification_id: int):
    conn = get_db()
    conn.execute("DELETE FROM notifications WHERE id = ? AND website_id = ?", (notification_id, website_id))
    conn.commit()
    audit("notification.delete", f"id={notification_id}")
    flash(t("notifications.deleted"), "info")
    return redirect(url_for("notifications.index", website_id=website_id))


@notifications_bp.post("/test")
@permission_required("edit")
@csrf_protect
def send_test(website_id: int):
    """Kirim pesan uji ke semua kanal aktif agar pengguna dapat memverifikasi."""
    from . import notifications

    conn = get_db()
    site = _site_or_404(conn, website_id)
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM notifications WHERE website_id = ? AND enabled = 1", (website_id,)
        ).fetchall()
    ]
    if not rows:
        flash(t("notifications.no_channels"), "warning")
        return redirect(url_for("notifications.index", website_id=website_id))
    example_findings = [{"severity": "critical", "title": t("notifications.test_title"), "location": site["url"]}]
    scan = {"id": 0, "score": 0, "grade": "-"}
    sent = 0
    for ch in rows:
        kind = ch["type"]
        target = ch["target"]
        threshold = ch.get("min_severity") or DEFAULT_MIN_SEVERITY
        ok = False
        if kind == "slack":
            ok = notifications.send_slack(target, notifications.format_slack(site, scan, example_findings, threshold))
        elif kind == "discord":
            ok = notifications.send_discord(
                target, notifications.format_discord(site, scan, example_findings, threshold)
            )
        elif kind == "email":
            body = notifications.format_plain(site, scan, example_findings, threshold)
            ok = notifications.send_email(
                target, f"[Aegira] test notification — {site['name']}", body, notifications.get_smtp_settings(conn)
            )
        elif kind == "webhook":
            ok = notifications._post_json(target, {"site": site, "scan": scan, "findings": example_findings}, 8.0)
        sent += 1 if ok else 0
    audit("notification.test", f"website_id={website_id} sent={sent}/{len(rows)}")
    flash(t("notifications.test_sent", sent=sent, total=len(rows)), "success" if sent else "warning")
    return redirect(url_for("notifications.index", website_id=website_id))
