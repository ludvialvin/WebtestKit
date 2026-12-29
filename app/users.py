"""Manajemen pengguna dan audit log (khusus admin).

Rute di sini dilindungi ``permission_required("manage_users")`` yang secara
praktis hanya dimiliki peran admin. Seluruh perubahan dicatat ke ``audit_log``.
"""

from __future__ import annotations

from flask import (
    Blueprint,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)
from werkzeug.security import generate_password_hash

from .auth import ROLE_LABELS, audit, csrf_protect, permission_required
from .db import get_db, utcnow
from .i18n import translate as t

users_bp = Blueprint("users", __name__, url_prefix="/users")

VALID_ROLES = ("admin", "auditor", "viewer")


def _creation_context(**extra):
    return {
        "role_labels": ROLE_LABELS,
        "valid_roles": VALID_ROLES,
        "active_page": "users",
        **extra,
    }


@users_bp.get("")
@permission_required("manage_users")
def index():
    conn = get_db()
    users = [
        dict(r)
        for r in conn.execute(
            "SELECT id, username, role, must_change_password, created_at, last_login_at FROM users ORDER BY id"
        ).fetchall()
    ]
    for u in users:
        u["last_login_at"] = u.get("last_login_at")
    return render_template("users.html", users=users, **_creation_context())


@users_bp.route("/new", methods=["GET", "POST"])
@permission_required("manage_users")
@csrf_protect
def create():
    error = None
    form = {"username": "", "role": "auditor"}
    if request.method == "POST":
        form["username"] = (request.form.get("username") or "").strip()
        form["role"] = request.form.get("role") or "auditor"
        password = request.form.get("password") or ""
        if not form["username"] or len(form["username"]) < 3:
            error = t("users.error_username")
        elif form["role"] not in VALID_ROLES:
            error = t("users.error_role")
        elif len(password) < 8:
            error = t("users.error_password")
        else:
            conn = get_db()
            if conn.execute("SELECT 1 FROM users WHERE username = ?", (form["username"],)).fetchone():
                error = t("users.error_exists")
            else:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, must_change_password, created_at)"
                    " VALUES (?, ?, ?, 1, ?)",
                    (form["username"], generate_password_hash(password), form["role"], utcnow()),
                )
                conn.commit()
                audit("user.create", f"username={form['username']} role={form['role']}")
                flash(t("users.created", username=form["username"]), "success")
                return redirect(url_for("users.index"))
    return render_template("user_form.html", error=error, form=form, **_creation_context())


@users_bp.post("/<int:user_id>/role")
@permission_required("manage_users")
@csrf_protect
def change_role(user_id: int):
    conn = get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    role = request.form.get("role") or ""
    if role not in VALID_ROLES:
        abort(400)
    if target["id"] == g.user["id"] and role != "admin":
        flash(t("users.error_self_demote"), "warning")
        return redirect(url_for("users.index"))
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    conn.commit()
    audit("user.role", f"username={target['username']} role={role}")
    flash(t("users.role_changed", username=target["username"], role=ROLE_LABELS[role]), "success")
    return redirect(url_for("users.index"))


@users_bp.post("/<int:user_id>/delete")
@permission_required("manage_users")
@csrf_protect
def delete(user_id: int):
    conn = get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    if target["id"] == g.user["id"]:
        flash(t("users.error_self_delete"), "warning")
        return redirect(url_for("users.index"))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    audit("user.delete", f"username={target['username']}")
    flash(t("users.deleted", username=target["username"]), "info")
    return redirect(url_for("users.index"))


@users_bp.get("/audit")
@permission_required("manage_users")
def audit_log():
    conn = get_db()
    limit = min(max(request.args.get("limit", type=int) or 200, 10), 1000)
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, ts, username, action, detail, ip FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    ]
    return render_template("audit.html", rows=rows, active_page="users", limit=limit)


@users_bp.route("/api-keys", methods=["GET", "POST"])
@permission_required("manage_users")
@csrf_protect
def api_keys():
    """Kelola kunci API untuk REST API (/api/v1)."""
    from .api_v1 import create_api_key

    conn = get_db()
    created_key = None
    if request.method == "POST":
        name = (request.form.get("name") or "").strip() or "Untitled"
        created_key = create_api_key(conn, g.user["id"], name)
        audit("apikey.create", f"name={name}")
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT k.id, k.name, k.created_at, k.last_used_at, k.enabled, u.username AS owner"
            " FROM api_keys k JOIN users u ON u.id = k.user_id ORDER BY k.id DESC"
        ).fetchall()
    ]
    return render_template(
        "api_keys.html",
        keys=rows,
        created_key=created_key,
        active_page="users",
    )


@users_bp.post("/api-keys/<int:key_id>/delete")
@permission_required("manage_users")
@csrf_protect
def api_key_delete(key_id: int):
    conn = get_db()
    conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
    conn.commit()
    audit("apikey.delete", f"id={key_id}")
    return redirect(url_for("users.api_keys"))


# ---------------------------------------------------------------------------
# Backup, restore, retensi (admin)
# ---------------------------------------------------------------------------
def _backup_dir():
    from flask import current_app

    return Path(current_app.config["DATABASE"]).parent / "backups"


from pathlib import Path  # noqa: E402


@users_bp.get("/backup")
@permission_required("manage_users")
def backup():
    """Halaman pengelolaan backup & retensi data."""
    from .backup import get_retention_days, list_backups, retention_summary

    conn = get_db()
    rows = list_backups(_backup_dir())
    summary = retention_summary(conn)
    return render_template(
        "backup.html",
        rows=rows,
        summary=summary,
        retention_days=get_retention_days(conn),
        active_page="users",
    )


@users_bp.post("/backup/create")
@permission_required("manage_users")
@csrf_protect
def backup_create():
    from flask import current_app

    from .backup import create_backup

    path = create_backup(current_app.config["DATABASE"], _backup_dir())
    audit("backup.create", f"name={path.name}")
    flash(t("backup.created", name=path.name), "success")
    return redirect(url_for("users.backup"))


@users_bp.post("/backup/restore")
@permission_required("manage_users")
@csrf_protect
def backup_restore():
    from .backup import restore_backup, validate_sqlite_file

    name = Path(request.form.get("name") or "").name
    target = _backup_dir() / name
    if not name or not target.exists() or not validate_sqlite_file(target):
        flash(t("backup.invalid"), "error")
        return redirect(url_for("users.backup"))
    try:
        restore_backup(get_db_path(), target)
    except Exception as exc:
        flash(t("backup.restore_failed", error=str(exc)), "error")
        return redirect(url_for("users.backup"))
    audit("backup.restore", f"name={name}")
    flash(t("backup.restored", name=name), "success")
    return redirect(url_for("users.backup"))


def get_db_path() -> str:
    from flask import current_app

    return current_app.config["DATABASE"]


@users_bp.post("/backup/retention")
@permission_required("manage_users")
@csrf_protect
def backup_retention():
    from .backup import cleanup_old_scans, set_retention_days

    try:
        days = int(request.form.get("retention_days") or 0)
    except ValueError:
        days = 0
    set_retention_days(get_db(), max(0, days))
    audit("retention.set", f"days={max(0, days)}")
    deleted = 0
    if request.form.get("run_now") == "on":
        deleted = cleanup_old_scans(get_db(), max(0, days))
    flash(t("retention.saved", days=max(0, days), deleted=deleted), "success")
    return redirect(url_for("users.backup"))
