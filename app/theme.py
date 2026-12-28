"""Preferensi tema (terang/gelap/mengikuti sistem).

Tema disimpan pada cookie agar dapat dibaca sebelum render pertama, sehingga
halaman tidak berkedip. Nilai yang sah: ``light``, ``dark``, ``system``.
Default ``system`` -> mengikuti preferensi sistem operasi pengguna.
"""

from __future__ import annotations

from typing import Any

from flask import Flask, g, request

COOKIE_NAME = "aegira_theme"
COOKIE_MAX_AGE = 60 * 60 * 24 * 365  # satu tahun
VALID_THEMES = ("light", "dark", "system")
DEFAULT_THEME = "system"


def read_theme() -> str:
    value = (request.cookies.get(COOKIE_NAME) or "").strip().lower()
    return value if value in VALID_THEMES else DEFAULT_THEME


def init_theme(app: Flask) -> None:
    """Daftarkan pemuatan tema dan filter cookie respons."""

    @app.before_request
    def _load_theme() -> None:
        theme = read_theme()
        g.theme = theme
        # "mode" dipakai untuk atribut class pada <html>; nilai "system"
        # diselesaikan di klien memakai prefers-color-scheme.
        g.theme_mode = "light" if theme == "light" else ("dark" if theme == "dark" else "dark")

    @app.after_request
    def _persist_theme(response: Any) -> Any:
        """Segarkan masa berlaku cookie tema agar pilihan pengguna bertahan."""
        pending = getattr(g, "theme_to_set", None)
        if pending:
            response.set_cookie(
                COOKIE_NAME,
                pending,
                max_age=COOKIE_MAX_AGE,
                httponly=False,  # dibaca JS untuk pratinjau instan
                samesite="Lax",
                secure=request.is_secure,
            )
        return response


def remember_theme(value: str) -> str:
    """Simpan pilihan tema untuk ditulis pada respons berikutnya."""
    from flask import g

    value = value if value in VALID_THEMES else DEFAULT_THEME
    g.theme_to_set = value
    g.theme = value
    g.theme_mode = "light" if value == "light" else ("dark" if value == "dark" else "dark")
    return value


def attach_theme_cookie(response: Any, value: str) -> Any:
    """Pasang cookie tema langsung pada objek respons (mis. hasil redirect)."""
    from flask import request

    value = value if value in VALID_THEMES else DEFAULT_THEME
    response.set_cookie(
        COOKIE_NAME,
        value,
        max_age=COOKIE_MAX_AGE,
        httponly=False,
        samesite="Lax",
        secure=request.is_secure,
    )
    return response


def theme_payload() -> dict[str, str]:
    """Data untuk tombol pengalih tema di UI."""
    current = getattr(g, "theme", DEFAULT_THEME)
    labels = {"light": "Terang", "dark": "Gelap", "system": "Sistem"}
    return {
        "current": current,
        "label": labels.get(current, "Sistem"),
    }
