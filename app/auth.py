"""Autentikasi: login admin, proteksi rute, dan token CSRF sederhana."""

from __future__ import annotations

import hmac
import secrets
from functools import wraps
from typing import Callable
from urllib.parse import urlparse

from flask import (
    Blueprint,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db, utcnow
from .i18n import translate

auth_bp = Blueprint("auth", __name__)

# Peran yang didukung dan hak aksesnya.
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"view", "scan", "edit", "delete", "manage_users", "settings"},
    "auditor": {"view", "scan", "edit"},
    "viewer": {"view"},
}
ROLE_LABELS = {"admin": "Admin", "auditor": "Auditor", "viewer": "Viewer"}


def user_can(permission: str) -> bool:
    """Apakah pengguna aktif memiliki hak akses tertentu."""
    user = g.get("user")
    if not user:
        return False
    return permission in ROLE_PERMISSIONS.get(user.get("role", ""), set())


def is_safe_redirect(target: str | None) -> bool:
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.netloc and not parsed.scheme and target.startswith("/")


def login_required(view: Callable):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if request.path.startswith("/api/") or request.headers.get("X-Requested-With") == "fetch":
                return {"error": "unauthorized"}, 401
            next_url = request.full_path if request.method == "GET" else None
            return redirect(url_for("auth.login", next=next_url))
        return view(*args, **kwargs)

    return wrapped


def permission_required(permission: str):
    """Batasi rute berdasarkan hak akses (view/scan/edit/delete/...)."""

    def decorator(view: Callable):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if not user_can(permission):
                if request.path.startswith("/api/") or request.headers.get("X-Requested-With") == "fetch":
                    return {"error": "forbidden"}, 403
                flash(translate("flash.forbidden"), "error")
                return redirect(url_for("main.dashboard"))
            return view(*args, **kwargs)

        return wrapped

    return decorator


def audit(action: str, detail: str = "") -> None:
    """Catat aktivitas pengguna ke audit_log (tidak pernah melempar error)."""
    try:
        user = g.get("user") or {}
        get_db().execute(
            "INSERT INTO audit_log (ts, username, user_id, action, detail, ip) VALUES (?, ?, ?, ?, ?, ?)",
            (
                utcnow(),
                user.get("username") or "-",
                user.get("id"),
                action[:80],
                str(detail)[:500],
                (request.headers.get("X-Forwarded-For") or request.remote_addr or "")[:60],
            ),
        )
        get_db().commit()
    except Exception:
        pass


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf() -> bool:
    expected = session.get("csrf_token") or ""
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    if not expected or not supplied:
        return False
    return hmac.compare_digest(expected, supplied)


def csrf_protect(view: Callable):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not validate_csrf():
            return {"error": "CSRF token tidak valid"}, 400
        return view(*args, **kwargs)

    return wrapped


@auth_bp.before_app_request
def load_user() -> None:
    user_id = session.get("user_id")
    g.user = None
    if user_id is not None:
        row = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is not None and row["role"] in ROLE_PERMISSIONS:
            g.user = dict(row)
        else:
            session.clear()

    if request.endpoint != "static":
        g.csrf_token = get_csrf_token()


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("user") is not None:
        return redirect(url_for("main.dashboard"))
    error = None
    if request.method == "POST":
        if not validate_csrf():
            error = translate("login.error_session")
        else:
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            row = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if row is not None and check_password_hash(row["password_hash"], password):
                session.clear()
                session["user_id"] = row["id"]
                session.permanent = True
                get_db().execute("UPDATE users SET last_login_at = ? WHERE id = ?", (utcnow(), row["id"]))
                get_db().commit()
                get_csrf_token()
                audit("auth.login", f"username={username}")
                next_url = request.args.get("next") or request.form.get("next")
                if is_safe_redirect(next_url):
                    return redirect(next_url)
                return redirect(url_for("main.dashboard"))
            error = translate("login.error_invalid")
    return render_template("login.html", error=error, next=request.args.get("next", ""))


@auth_bp.post("/logout")
def logout():
    if validate_csrf():
        audit("auth.logout", "")
        session.clear()
        flash(translate("password.logged_out"), "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    error = None
    if request.method == "POST":
        if not validate_csrf():
            error = translate("password.error_csrf")
        else:
            current = request.form.get("current_password") or ""
            new = request.form.get("new_password") or ""
            confirm = request.form.get("confirm_password") or ""
            user = get_db().execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()
            if not check_password_hash(user["password_hash"], current):
                error = translate("password.error_current")
            elif len(new) < 8:
                error = translate("password.error_length")
            elif new != confirm:
                error = translate("password.error_mismatch")
            else:
                get_db().execute(
                    "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                    (generate_password_hash(new), g.user["id"]),
                )
                get_db().commit()
                audit("auth.password_change", "self")
                flash(translate("password.success"), "success")
                return redirect(url_for("main.dashboard"))
    return render_template("password.html", error=error)
