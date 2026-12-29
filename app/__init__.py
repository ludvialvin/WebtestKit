"""Application factory Aegira."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

from flask import Flask, g, render_template, request

from . import auth, db, routes
from .constants import APP_NAME, APP_TAGLINE, APP_VERSION
from .scanner.engine import ScanRunner

BASE_DIR = Path(__file__).resolve().parent.parent
APP_SLUG = "aegira"
DEFAULT_DB = BASE_DIR / "data" / f"{APP_SLUG}.sqlite3"


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=False)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32),
        DATABASE=str(DEFAULT_DB),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=4 * 1024 * 1024,
        JSON_SORT_KEYS=False,
    )
    if config:
        app.config.update(config)

    app.teardown_appcontext(db.close_db)

    runner = ScanRunner(
        app.config["DATABASE"],
        db.connect,
        max_concurrency=app.config.get("SCAN_MAX_CONCURRENCY", 4),
    )
    app.extensions["scan_runner"] = runner

    # Scheduler pemindaian otomatis (aktif kecuali dinonaktifkan, mis. saat tes).
    from .scheduler import Scheduler

    scheduler = Scheduler(
        app.config["DATABASE"],
        runner,
        interval_seconds=app.config.get("SCHEDULER_INTERVAL", 60),
        db_factory=db.connect,
    )
    app.extensions["scheduler"] = scheduler
    if app.config.get("SCHEDULER_ENABLED", True):
        scheduler.start()

    from .api_v1 import api_bp
    from .notification_routes import notifications_bp
    from .users import users_bp

    app.register_blueprint(auth.auth_bp)
    app.register_blueprint(routes.main_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(notifications_bp)
    app.register_blueprint(api_bp)

    # Diimpor di sini agar tema terbaca sebelum blueprint (menghindari impor melingkar).
    from . import theme as theme_module
    from .i18n import init_i18n

    theme_module.init_theme(app)
    init_i18n(app)

    from .highlight import register_jinja as register_highlight

    register_highlight(app)

    @app.context_processor
    def inject_globals():
        from .constants import (
            category_meta_localized,
            check_status_meta_localized,
            confidence_meta_localized,
            finding_status_meta_localized,
            grade_meta_localized,
            scan_status_meta_localized,
            severity_meta_localized,
        )

        return {
            "current_user": g.get("user"),
            "csrf_token": g.get("csrf_token", ""),
            "can": auth.user_can,
            "app_name": APP_NAME,
            "app_version": APP_VERSION,
            "app_tagline": APP_TAGLINE,
            "app_slug": APP_SLUG,
            "use_tailwind_cdn": not (BASE_DIR / "app" / "static" / "css" / "tailwind.css").exists(),
            "theme": g.get("theme", "system"),
            "theme_mode": g.get("theme_mode", "dark"),
            # meta terterjemahkan (label mengikuti bahasa aktif)
            "severity_meta": severity_meta_localized(),
            "check_status_meta": check_status_meta_localized(),
            "scan_status_meta": scan_status_meta_localized(),
            "finding_status_meta": finding_status_meta_localized(),
            "confidence_meta": confidence_meta_localized(),
            "grade_meta": grade_meta_localized(),
            "category_meta": category_meta_localized(),
        }

    @app.errorhandler(404)
    def not_found(error):
        return (
            render_template("error.html", code=404, message="Halaman tidak ditemukan", app_name=APP_NAME),
            404,
        )

    @app.errorhandler(500)
    def server_error(error):
        return (
            render_template("error.html", code=500, message="Terjadi kesalahan pada server", app_name=APP_NAME),
            500,
        )

    @app.template_filter("datetime_id")
    def datetime_id(value: str | None) -> str:
        if not value:
            return "—"
        text = str(value).replace("T", " ").replace("Z", "")
        return text

    @app.template_filter("duration")
    def duration(value) -> str:
        if value is None:
            return "—"
        try:
            ms = int(value)
        except (TypeError, ValueError):
            return "—"
        if ms < 1000:
            return f"{ms} ms"
        return f"{ms / 1000:.1f} s"

    @app.before_request
    def _remember_path():
        if request.endpoint and request.endpoint != "static":
            g.active_endpoint = request.endpoint

    return app


def bootstrap_db(app: Flask) -> dict:
    """Siapkan skema database dan akun admin default."""
    return db.init_database(
        app.config["DATABASE"],
        admin_username=os.environ.get("ADMIN_USERNAME"),
        admin_password=os.environ.get("ADMIN_PASSWORD"),
    )
