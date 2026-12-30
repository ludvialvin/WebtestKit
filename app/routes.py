"""Blueprint utama: dashboard, websites, scan, detail, findings, API status."""

from __future__ import annotations

import json
from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from .auth import audit, csrf_protect, login_required, permission_required
from .constants import (
    APP_NAME,
    APP_VERSION,
    CATEGORY_ORDER,
    FINDING_STATUS_META,
    SEVERITY_META,
    SEVERITY_ORDER,
    category_meta_localized,
    check_status_meta_localized,
    confidence_meta_localized,
    finding_status_meta_localized,
    grade_for_score,
    grade_meta_localized,
    scan_status_meta_localized,
    severity_meta_localized,
)
from .db import get_db, utcnow
from .i18n import (
    SUPPORTED_LANGUAGES,
    attach_language_cookie,
    normalize_language,
    remember_language,
)
from .i18n import translate as t
from .pdf import scan_report_pdf
from .report import scan_report_markdown
from .scanner.engine import ScanRunner
from .scanner.http_utils import normalize_target
from .scanner.registry import get_checks, merge_config
from .services import (
    active_scan_for_website,
    dashboard_stats,
    latest_scan_ids,
    localize_finding,
    scan_detail,
    website_detail,
    website_list,
)
from .theme import VALID_THEMES, attach_theme_cookie, remember_theme

main_bp = Blueprint("main", __name__)


def _template_context(**extra: Any) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "severity_meta": SEVERITY_META,
        "severity_order": SEVERITY_ORDER,
        "check_status_meta": check_status_meta_localized(),
        "scan_status_meta": scan_status_meta_localized(),
        "finding_status_meta": finding_status_meta_localized(),
        "confidence_meta": confidence_meta_localized(),
        "category_meta": category_meta_localized(),
        "category_order": CATEGORY_ORDER,
        "grade_meta": grade_meta_localized(),
        "grade_for_score": grade_for_score,
        "active_page": "",
    }
    ctx.update(extra)
    return ctx


def _parse_header_lines(text: str) -> dict[str, str]:
    """Ubah baris 'Nama: nilai' menjadi dict header autentikasi."""
    headers: dict[str, str] = {}
    for line in (text or "").splitlines():
        if ":" in line:
            name, _, value = line.partition(":")
            name, value = name.strip(), value.strip()
            if name and value and len(name) < 100:
                headers[name] = value[:2000]
    return headers


def _schedule_info(conn, website_id: int) -> dict[str, Any]:
    """Ringkasan jadwal scan sebuah website untuk ditampilkan di UI."""
    from .scheduler import FREQUENCIES, get_schedule

    row = get_schedule(conn, website_id)
    if not row:
        return {"enabled": False, "frequency": "daily", "next_run_at": None, "last_run_at": None}
    return {
        "enabled": bool(row.get("enabled")),
        "frequency": row.get("frequency") or "daily",
        "next_run_at": row.get("next_run_at"),
        "last_run_at": row.get("last_run_at"),
        "frequencies": list(FREQUENCIES.keys()),
    }


def _runner() -> ScanRunner:
    return current_app.extensions["scan_runner"]


@main_bp.get("/")
@login_required
def dashboard():
    conn = get_db()
    stats = dashboard_stats(conn)
    sev_meta = severity_meta_localized()
    cat_meta = category_meta_localized()
    chart_data = {
        "severity": [
            {"label": sev_meta[s]["label"], "value": stats["severity_counts"].get(s, 0), "color": sev_meta[s]["color"]}
            for s in SEVERITY_ORDER
        ],
        "checkStatus": [
            {"label": t(f"check_status.{key}"), "value": stats["check_status_counts"].get(key, 0)}
            for key in ("pass", "warn", "fail", "info", "error")
        ],
        "category": [
            {"label": cat_meta[c]["label"], "value": stats["category_avg"].get(c), "color": cat_meta[c]["color"]}
            for c in CATEGORY_ORDER
        ],
        "trend": [
            {
                "label": f"#{t['id']} {t['website_name'][:14]}",
                "value": t["score"],
                "date": t["finished_at"],
            }
            for t in stats["trend"]
        ],
    }
    from .services import findings_heatmap, score_trend_by_website

    heat = findings_heatmap(conn)
    chart_data["heatmap"] = {
        "categories": [cat_meta[c]["label"] for c in heat["categories"]],
        "scans": heat["scans"],
        "max": heat["max"],
    }
    chart_data["perSite"] = score_trend_by_website(conn)
    return render_template(
        "dashboard.html",
        **{**_template_context(active_page="dashboard"), "stats": stats, "chart_data": chart_data},
    )


@main_bp.get("/api/dashboard")
@login_required
def api_dashboard():
    stats = dashboard_stats(get_db())
    return jsonify(
        {
            "website_count": stats["website_count"],
            "scan_count": stats["scan_count"],
            "running_count": stats["running_count"],
            "avg_score": stats["avg_score"],
            "severity": stats["severity_counts"],
            "check_status": stats["check_status_counts"],
            "category_avg": stats["category_avg"],
            "running": [
                dict(r)
                for r in get_db()
                .execute(
                    "SELECT s.id, s.website_id, s.status, s.progress, s.current_check, w.name AS website_name"
                    " FROM scans s JOIN websites w ON w.id = s.website_id WHERE s.status IN ('queued','running')"
                )
                .fetchall()
            ],
        }
    )


@main_bp.get("/monitor")
@login_required
def monitor():
    """Papan pemantauan langsung untuk semua pemindaian yang berjalan."""
    conn = get_db()
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT s.*, w.name AS website_name, w.url AS website_url FROM scans s"
            " JOIN websites w ON w.id = s.website_id"
            " WHERE s.status IN ('queued','running') ORDER BY s.id DESC"
        ).fetchall()
    ]
    recent = [
        dict(r)
        for r in conn.execute(
            "SELECT s.*, w.name AS website_name FROM scans s JOIN websites w ON w.id = s.website_id"
            " WHERE s.status IN ('done','failed') ORDER BY s.id DESC LIMIT 8"
        ).fetchall()
    ]
    return render_template(
        "monitor.html",
        **{**_template_context(active_page="monitor"), "running": rows, "recent": recent},
    )


@main_bp.get("/api/monitor")
@login_required
def api_monitor():
    """Status semua scan berjalan (dipolling oleh papan monitoring)."""
    conn = get_db()
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT s.id, s.website_id, s.status, s.progress, s.current_check, s.checks_done, s.checks_total,"
            " s.findings_count, s.started_at, w.name AS website_name, w.url AS website_url"
            " FROM scans s JOIN websites w ON w.id = s.website_id"
            " WHERE s.status IN ('queued','running') ORDER BY s.id DESC"
        ).fetchall()
    ]
    return jsonify({"running": rows})


@main_bp.get("/websites")
@login_required
def websites():
    conn = get_db()
    sites = website_list(conn)
    for site in sites:
        active = active_scan_for_website(conn, site["id"])
        site["active_scan"] = active
        site["is_scanning"] = active is not None
    return render_template(
        "websites.html",
        **{**_template_context(active_page="websites"), "sites": sites},
    )


@main_bp.route("/websites/new", methods=["GET", "POST"])
@permission_required("edit")
@csrf_protect
def website_new():
    error = None
    form = {"name": "", "url": "", "notes": ""}
    if request.method == "POST":
        form["name"] = (request.form.get("name") or "").strip()
        form["url"] = (request.form.get("url") or "").strip()
        form["notes"] = (request.form.get("notes") or "").strip()
        try:
            url, host = normalize_target(form["url"])
        except ValueError as exc:
            error = str(exc)
        else:
            if not form["name"]:
                form["name"] = host
            conn = get_db()
            exists = conn.execute("SELECT id FROM websites WHERE url = ?", (url,)).fetchone()
            if exists:
                error = "Website dengan URL tersebut sudah terdaftar."
            else:
                now = utcnow()
                cur = conn.execute(
                    "INSERT INTO websites (name, url, host, notes, config, status, created_at, updated_at)"
                    " VALUES (?, ?, ?, ?, ?, 'idle', ?, ?)",
                    (form["name"][:120], url[:500], host, form["notes"][:2000], "{}", now, now),
                )
                conn.commit()
                audit("website.create", f"{form['name']} {url}")
                flash(t("flash.website_added", name=form["name"]), "success")
                return redirect(url_for("main.website_detail_view", website_id=cur.lastrowid))
    return render_template(
        "website_form.html",
        **{**_template_context(active_page="websites"), "error": error, "form": form},
    )


@main_bp.post("/websites/<int:website_id>/pin")
@permission_required("edit")
@csrf_protect
def website_toggle_pin(website_id: int):
    """Pin / unpin website di daftar (bookmark favorit)."""
    conn = get_db()
    site = conn.execute("SELECT id, pinned FROM websites WHERE id = ?", (website_id,)).fetchone()
    if site is None:
        abort(404)
    new_value = 0 if site["pinned"] else 1
    conn.execute("UPDATE websites SET pinned = ?, updated_at = ? WHERE id = ?", (new_value, utcnow(), website_id))
    conn.commit()
    audit("website.pin", f"website_id={website_id} pinned={new_value}")
    target = request.form.get("next")
    if target and target.startswith("/"):
        return redirect(target)
    return redirect(url_for("main.websites"))


@main_bp.get("/websites/<int:website_id>")
@login_required
def website_detail_view(website_id: int):
    conn = get_db()
    detail = website_detail(conn, website_id)
    if detail is None:
        abort(404)
    active = active_scan_for_website(conn, website_id)
    detail["active_scan"] = active
    config = merge_config(detail["config"])
    # Peta reason: check yang dinonaktifkan
    disabled = [c for c, on in (config.get("checks") or {}).items() if not on]
    return render_template(
        "website_detail.html",
        **{
            **_template_context(active_page="websites"),
            "site": detail,
            "active_scan": active,
            "disabled_checks": disabled,
        },
    )


@main_bp.route("/websites/<int:website_id>/config", methods=["GET", "POST"])
@permission_required("edit")
@csrf_protect
def website_config(website_id: int):
    conn = get_db()
    site = conn.execute("SELECT * FROM websites WHERE id = ?", (website_id,)).fetchone()
    if site is None:
        abort(404)
    site = dict(site)
    current = merge_config(site["config"])
    error = None
    if request.method == "POST":
        raw_checks = {}
        for spec in get_checks():
            raw_checks[spec.id] = spec.id in request.form.getlist("checks")
        payload = {
            "timeout": request.form.get("timeout", current["timeout"]),
            "max_requests": request.form.get("max_requests", current["max_requests"]),
            "user_agent": request.form.get("user_agent", current["user_agent"]),
            "verify_tls": request.form.get("verify_tls") == "on",
            "ports": request.form.get("ports", ""),
            "extra_paths": request.form.get("extra_paths", ""),
            "checks": raw_checks,
            "crawl_depth": request.form.get("crawl_depth", current.get("crawl_depth", 2)),
            "crawl_max_urls": request.form.get("crawl_max_urls", current.get("crawl_max_urls", 40)),
            "max_payloads_per_param": request.form.get(
                "max_payloads_per_param", current.get("max_payloads_per_param", 6)
            ),
            "active_injection": request.form.get("active_injection") == "on",
            "auth_cookie": request.form.get("auth_cookie", current.get("auth_cookie", "")),
            "auth_headers": _parse_header_lines(request.form.get("auth_headers", "")),
        }
        if not any(raw_checks.values()):
            error = "Pilih minimal satu pemeriksaan."
        else:
            config = merge_config(payload)
            conn.execute(
                "UPDATE websites SET config = ?, updated_at = ? WHERE id = ?",
                (json.dumps(config, ensure_ascii=False), utcnow(), website_id),
            )
            # simpan jadwal pemindaian otomatis bila diisi
            from .scheduler import FREQUENCIES, upsert_schedule

            schedule_enabled = request.form.get("schedule_enabled") == "on"
            frequency = request.form.get("schedule_frequency", "daily")
            if frequency in FREQUENCIES:
                upsert_schedule(conn, website_id, frequency, schedule_enabled)
            conn.commit()
            audit("website.config", f"website_id={website_id}")
            flash(t("flash.config_saved"), "success")
            return redirect(url_for("main.website_detail_view", website_id=website_id))
        current = merge_config(payload)
    checks_by_cat: dict[str, list[Any]] = {c: [] for c in CATEGORY_ORDER}
    for spec in get_checks():
        checks_by_cat.setdefault(spec.category, []).append(
            {"spec": spec, "enabled": bool(current["checks"].get(spec.id, spec.default_enabled))}
        )
    return render_template(
        "website_config.html",
        **{
            **_template_context(active_page="websites"),
            "site": site,
            "config": current,
            "checks_by_cat": checks_by_cat,
            "error": error,
            "ports_text": ", ".join(str(p) for p in current["ports"]),
            "extra_paths_text": "\n".join(current["extra_paths"]),
            "schedule": _schedule_info(conn, website_id),
            "auth_headers_text": "\n".join(f"{k}: {v}" for k, v in (current.get("auth_headers") or {}).items()),
        },
    )


@main_bp.post("/websites/<int:website_id>/scan")
@permission_required("scan")
@csrf_protect
def website_scan(website_id: int):
    conn = get_db()
    site = conn.execute("SELECT * FROM websites WHERE id = ?", (website_id,)).fetchone()
    if site is None:
        abort(404)
    active = active_scan_for_website(conn, website_id)
    if active is not None:
        flash(t("flash.scan_running"), "warning")
        return redirect(request.form.get("next") or url_for("main.website_detail_view", website_id=website_id))
    config = merge_config(site["config"])
    if not any((config.get("checks") or {}).values()):
        flash(t("flash.no_active_checks"), "warning")
        return redirect(url_for("main.website_config", website_id=website_id))
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO scans (website_id, status, config, created_at) VALUES (?, 'queued', ?, ?)",
        (website_id, json.dumps(config, ensure_ascii=False), now),
    )
    conn.execute("UPDATE websites SET status = 'running', updated_at = ? WHERE id = ?", (now, website_id))
    conn.commit()
    scan_id = cur.lastrowid
    _runner().submit(scan_id, getattr(g, "lang", None))
    audit("scan.start", f"scan_id={scan_id} website_id={website_id}")
    flash(t("flash.scan_started", id=scan_id), "success")
    target = request.form.get("next")
    if target and target.startswith("/"):
        return redirect(target)
    return redirect(url_for("main.website_detail_view", website_id=website_id))


@main_bp.post("/websites/<int:website_id>/delete")
@permission_required("delete")
@csrf_protect
def website_delete(website_id: int):
    conn = get_db()
    active = active_scan_for_website(conn, website_id)
    if active is not None:
        flash(t("flash.cannot_delete_scanning"), "warning")
        return redirect(url_for("main.websites"))
    conn.execute("DELETE FROM websites WHERE id = ?", (website_id,))
    conn.commit()
    audit("website.delete", f"website_id={website_id}")
    flash(t("flash.website_deleted"), "info")
    return redirect(url_for("main.websites"))


@main_bp.get("/scans/<int:scan_id>")
@login_required
def scan_view(scan_id: int):
    conn = get_db()
    data = scan_detail(conn, scan_id)
    if data is None:
        abort(404)
    return render_template(
        "scan_detail.html",
        **{**_template_context(active_page="websites"), "scan": data},
    )


@main_bp.get("/scans/<int:scan_id>/compare")
@login_required
def scan_compare(scan_id: int):
    """Bandingkan scan ini dengan scan sebelumnya (temuan baru/membaik/tetap)."""
    from .services import compare_scans, previous_done_scan

    conn = get_db()
    data = scan_detail(conn, scan_id)
    if data is None:
        abort(404)
    prev_id = previous_done_scan(conn, scan_id)
    if prev_id is None:
        diff = None
    else:
        diff = compare_scans(conn, scan_id, prev_id)
    return render_template(
        "scan_compare.html",
        **{**_template_context(active_page="websites"), "scan": data, "diff": diff},
    )


@main_bp.get("/scans/<int:scan_id>/status")
@login_required
def scan_status(scan_id: int):
    conn = get_db()
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return jsonify({"error": "not found"}), 404
    logs = conn.execute("SELECT ts, level, message FROM scan_logs WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
    checks = conn.execute(
        "SELECT check_id, name, category, status, score, summary, duration_ms FROM check_results WHERE scan_id = ? ORDER BY id",
        (scan_id,),
    ).fetchall()
    findings = conn.execute(
        "SELECT id, title, severity, category FROM findings WHERE scan_id = ? ORDER BY id",
        (scan_id,),
    ).fetchall()
    return jsonify(
        {
            "id": scan["id"],
            "status": scan["status"],
            "progress": scan["progress"],
            "current_check": scan["current_check"],
            "checks_total": scan["checks_total"],
            "checks_done": scan["checks_done"],
            "score": scan["score"],
            "grade": scan["grade"],
            "findings_count": scan["findings_count"],
            "error": scan["error"],
            "finished_at": scan["finished_at"],
            "logs": [dict(l) for l in logs[-200:]],
            "checks": [dict(c) for c in checks],
            "findings": [dict(f) for f in findings],
        }
    )


@main_bp.get("/scans/<int:scan_id>/report")
@login_required
def scan_report(scan_id: int):
    data = scan_detail(get_db(), scan_id)
    if data is None:
        abort(404)
    markdown = scan_report_markdown(data)
    filename = f"laporan-scan-{scan_id}.md"
    return Response(
        markdown,
        mimetype="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _slugify_filename(value: str, fallback: str = "target") -> str:
    """Ubah nama website menjadi bagian nama file yang aman."""
    keep = [ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in (value or "")]
    slug = "".join(keep).strip("-").lower()
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug[:60] or fallback


@main_bp.get("/scans/<int:scan_id>/report.pdf")
@login_required
def scan_report_pdf_view(scan_id: int):
    """Unduh laporan hasil pemindaian dalam format PDF."""
    data = scan_detail(get_db(), scan_id)
    if data is None:
        abort(404)
    site_name = (data.get("website") or {}).get("name") or "target"
    try:
        pdf_bytes = scan_report_pdf(data)
    except Exception as exc:  # kegagalan render PDF tidak boleh menjatuhkan aplikasi
        current_app.logger.exception("Gagal membuat PDF untuk scan %s", scan_id)
        flash(t("flash.pdf_failed", error=f"{type(exc).__name__}: {exc}"), "error")
        return redirect(url_for("main.scan_view", scan_id=scan_id))
    filename = f"laporan-{_slugify_filename(site_name)}-scan-{scan_id}.pdf"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(pdf_bytes)),
            "Cache-Control": "no-store",
        },
    )


def _finding_filters_from_request() -> tuple[str, str, str, int | None, bool]:
    severity = request.args.get("severity", "")
    status = request.args.get("status", "")
    website_filter = request.args.get("website", type=int)
    latest_only = request.args.get("latest") == "1"
    return severity, status, website_filter, latest_only


def _query_findings(
    conn, severity, status, website_filter, latest_only, limit: int | None = 300
) -> list[dict[str, Any]]:
    sql = (
        "SELECT f.*, w.name AS website_name, w.url AS website_url FROM findings f"
        " JOIN websites w ON w.id = f.website_id WHERE 1=1"
    )
    params: list[Any] = []
    if severity in SEVERITY_ORDER:
        sql += " AND f.severity = ?"
        params.append(severity)
    if status in FINDING_STATUS_META:
        sql += " AND f.status = ?"
        params.append(status)
    if website_filter:
        sql += " AND f.website_id = ?"
        params.append(website_filter)
    if latest_only:
        latest = latest_scan_ids(conn)
        if not latest:
            sql += " AND 1=0"
        else:
            sql += f" AND f.scan_id IN ({','.join('?' for _ in latest)})"
            params.extend(latest)
    sql += (
        " ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
        " WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id DESC"
    )
    if limit is not None:
        sql += " LIMIT ?"
        params.append(limit)
    return [localize_finding(dict(r)) for r in conn.execute(sql, params).fetchall()]


@main_bp.get("/findings/export")
@login_required
def findings_export():
    """Ekspor daftar temuan (format csv/json) sesuai filter aktif."""
    conn = get_db()
    fmt = (request.args.get("format") or "csv").lower()
    severity, status, website_filter, latest_only = _finding_filters_from_request()
    rows = _query_findings(conn, severity, status, website_filter, latest_only, limit=None)
    fields = [
        "id",
        "website_name",
        "website_url",
        "scan_id",
        "check_id",
        "category",
        "severity",
        "confidence",
        "title",
        "description",
        "evidence",
        "recommendation",
        "location",
        "status",
        "created_at",
    ]
    if fmt == "json":
        payload = [{k: (row.get(k) if row.get(k) is not None else "") for k in fields} for row in rows]
        body = json.dumps(payload, ensure_ascii=False, indent=2)
        return Response(
            body,
            mimetype="application/json",
            headers={"Content-Disposition": 'attachment; filename="findings.json"'},
        )
    # CSV
    import csv
    import io

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: (row.get(k) if row.get(k) is not None else "") for k in fields})
    return Response(
        buffer.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="findings.csv"'},
    )


@main_bp.get("/findings/kanban")
@login_required
def findings_kanban():
    """Papan kanban temuan per status (drag & drop)."""
    conn = get_db()
    severity, status, website_filter, latest_only = _finding_filters_from_request()
    rows = _query_findings(conn, severity, status, website_filter, latest_only, limit=500)
    columns: dict[str, list[dict[str, Any]]] = {key: [] for key in FINDING_STATUS_META}
    for row in rows:
        columns.setdefault(row.get("status") or "open", []).append(row)
    sites = [dict(r) for r in conn.execute("SELECT id, name FROM websites ORDER BY name").fetchall()]
    return render_template(
        "findings_kanban.html",
        **{
            **_template_context(active_page="findings"),
            "columns": columns,
            "status_order": list(FINDING_STATUS_META.keys()),
            "sites": sites,
            "filters": {"severity": severity, "status": status, "website": website_filter, "latest": latest_only},
        },
    )


@main_bp.get("/findings")
@login_required
def findings():
    conn = get_db()
    severity = request.args.get("severity", "")
    status = request.args.get("status", "")
    website_filter = request.args.get("website", type=int)
    latest_only = request.args.get("latest") == "1"
    sql = (
        "SELECT f.*, w.name AS website_name, w.url AS website_url FROM findings f"
        " JOIN websites w ON w.id = f.website_id WHERE 1=1"
    )
    params: list[Any] = []
    if severity in SEVERITY_ORDER:
        sql += " AND f.severity = ?"
        params.append(severity)
    if status in FINDING_STATUS_META:
        sql += " AND f.status = ?"
        params.append(status)
    if website_filter:
        sql += " AND f.website_id = ?"
        params.append(website_filter)
    if latest_only:
        latest = latest_scan_ids(conn)
        if not latest:
            sql += " AND 1=0"
        else:
            sql += f" AND f.scan_id IN ({','.join('?' for _ in latest)})"
            params.extend(latest)
    sql += (
        " ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
        " WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id DESC LIMIT 300"
    )
    rows = [localize_finding(dict(r)) for r in conn.execute(sql, params).fetchall()]
    sites = [dict(r) for r in conn.execute("SELECT id, name FROM websites ORDER BY name").fetchall()]
    return render_template(
        "findings.html",
        **{
            **_template_context(active_page="findings"),
            "findings": rows,
            "sites": sites,
            "filters": {
                "severity": severity,
                "status": status,
                "website": website_filter,
                "latest": latest_only,
            },
        },
    )


@main_bp.post("/findings/<int:finding_id>/status")
@permission_required("edit")
@csrf_protect
def finding_status(finding_id: int):
    conn = get_db()
    new_status = request.form.get("status", "open")
    if new_status not in FINDING_STATUS_META:
        abort(400)
    conn.execute("UPDATE findings SET status = ? WHERE id = ?", (new_status, finding_id))
    conn.commit()
    return redirect(request.form.get("next") or request.referrer or url_for("main.findings"))


@main_bp.post("/language")
@login_required
@csrf_protect
def set_language():
    """Ganti bahasa antarmuka (Inggris/Indonesia)."""
    value = (request.form.get("lang") or request.form.get("language") or "").strip()
    code = normalize_language(value)
    if code not in SUPPORTED_LANGUAGES:
        flash(t("lang.invalid"), "error")
        return redirect(request.form.get("next") or url_for("main.settings"))
    remember_language(code)
    audit("settings.language", f"lang={code}")
    flash(t("flash.language_changed", language=t(f"lang.{'english' if code == 'en' else 'indonesian'}")), "success")
    target = request.form.get("next")
    if target and target.startswith("/"):
        return attach_language_cookie(redirect(target), code)
    return attach_language_cookie(redirect(url_for("main.settings")), code)


@main_bp.get("/checks")
@login_required
def checks_view():
    checks = get_checks()
    return render_template(
        "checks.html",
        **{**_template_context(active_page="checks"), "checks": checks},
    )


@main_bp.route("/settings", methods=["GET", "POST"])
@login_required
@csrf_protect
def settings():
    """Preferensi tampilan: tema terang/gelap/mengikuti sistem."""
    saved = False
    if request.method == "POST":
        value = (request.form.get("theme") or "").strip().lower()
        if value in VALID_THEMES:
            remember_theme(value)
            audit("settings.theme", f"theme={value}")
            saved = True
            flash(t(f"settings.theme_saved_{value}"), "success")
            return attach_theme_cookie(redirect(url_for("main.settings")), value)
        flash(t("settings.theme_invalid"), "error")

    conn = get_db()
    total_sites = conn.execute("SELECT COUNT(*) AS c FROM websites").fetchone()["c"]
    total_scans = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"]
    return render_template(
        "settings.html",
        **{
            **_template_context(active_page="settings"),
            "saved": saved,
            "theme_raw": getattr(g, "theme", "system"),
            "total_sites": total_sites,
            "total_scans": total_scans,
        },
    )
