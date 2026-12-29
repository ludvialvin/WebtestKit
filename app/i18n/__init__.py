"""Mesin i18n: resolusi bahasa aktif dan penerjemahan teks.

Bahasa disimpan di cookie ``aegira_lang`` agar dapat dibaca sebelum render
pertama. Urutan prioritas:

1. cookie ``aegira_lang`` (pilihan eksplisit pengguna),
2. parameter ``?lang=`` (tautan berbagi/pratinjau),
3. header ``Accept-Language`` peramban,
4. default aplikasi: **Inggris**.
"""

from __future__ import annotations

from typing import Any

from flask import Flask, g, request

from .catalog import (
    CATALOG,
    DEFAULT_LANGUAGE,
    LANGUAGE_NATIVE,
    LANGUAGES,
    SUPPORTED_LANGUAGES,
)
from .checks_catalog import CHECKS_CATALOG
from .checks_catalog_extra import NEW_CHECKS_CATALOG

COOKIE_NAME = "aegira_lang"
COOKIE_MAX_AGE = 60 * 60 * 24 * 365  # satu tahun

TRANSLATIONS: dict[str, dict[str, str]] = {**CATALOG, **CHECKS_CATALOG, **NEW_CHECKS_CATALOG}


class _SafeDict(dict):
    """Format map yang membiarkan placeholder tak dikenal apa adanya."""

    def __missing__(self, key: str) -> str:  # pragma: no cover - jalur sederhana
        return "{" + key + "}"


def normalize_language(value: str | None) -> str | None:
    """Kembalikan kode bahasa yang sah dari masukan bebas, atau None."""
    if not value:
        return None
    code = value.strip().lower().replace("_", "-")
    if code in SUPPORTED_LANGUAGES:
        return code
    primary = code.split("-")[0]
    if primary in SUPPORTED_LANGUAGES:
        return primary
    # Terima nama lengkap seperti "indonesian" / "inggris"
    aliases = {
        "indonesian": "id",
        "indonesia": "id",
        "inggris": "id",
        "bahasa": "id",
        "english": "en",
        "eng": "en",
        "en-us": "en",
        "en-gb": "en",
        "id-id": "id",
    }
    return aliases.get(code) or aliases.get(primary)


def detect_from_header(header: str | None) -> str | None:
    """Ambil bahasa pertama yang didukung dari header Accept-Language."""
    if not header:
        return None
    for part in header.split(","):
        candidate = part.split(";")[0].strip()
        found = normalize_language(candidate)
        if found:
            return found
    return None


def resolve_language() -> str:
    """Tentukan bahasa aktif untuk permintaan saat ini."""
    from_cookie = normalize_language(request.cookies.get(COOKIE_NAME))
    if from_cookie:
        return from_cookie
    from_query = normalize_language(request.args.get("lang"))
    if from_query:
        return from_query
    from_header = detect_from_header(request.headers.get("Accept-Language"))
    if from_header:
        return from_header
    return DEFAULT_LANGUAGE


def get_language() -> str:
    """Bahasa aktif (aman dipanggil di luar konteks permintaan)."""
    lang = getattr(g, "lang", None)
    return lang if lang in SUPPORTED_LANGUAGES else DEFAULT_LANGUAGE


def translate(key: str, lang: str | None = None, **params: Any) -> str:
    """Terjemahkan ``key`` ke bahasa ``lang`` (default: bahasa aktif).

    Placeholder memakai gaya ``{nama}``. Jika kunci tidak ditemukan, kunci
    dikembalikan apa adanya agar masalah terjemahan langsung terlihat.
    """
    language = lang or get_language()
    entry = TRANSLATIONS.get(key)
    if not entry:
        return key
    text = entry.get(language) or entry.get(DEFAULT_LANGUAGE) or key
    if params:
        try:
            return text.format_map(_SafeDict(params))
        except (KeyError, IndexError, ValueError):
            return text
    return text


def translate_with_fallback(key: str, fallback: str, lang: str | None = None, **params: Any) -> str:
    """Seperti :func:`translate`, tetapi memakai ``fallback`` bila kunci tidak ada."""
    if key not in TRANSLATIONS:
        text = fallback
    else:
        text = translate(key, lang)
    if params:
        try:
            return text.format_map(_SafeDict(params))
        except (KeyError, IndexError, ValueError):
            return text
    return text


def has_translation(key: str) -> bool:
    return key in TRANSLATIONS


def language_options() -> list[dict[str, str]]:
    """Daftar bahasa untuk pemilih bahasa di UI."""
    current = get_language()
    return [{"code": code, "name": name, "short": short, "active": code == current} for code, name, short in LANGUAGES]


def init_i18n(app: Flask) -> None:
    """Daftarkan hook bahasa dan helper template."""

    @app.before_request
    def _load_language() -> None:
        g.lang = resolve_language()

    @app.after_request
    def _persist_language(response: Any) -> Any:
        pending = getattr(g, "lang_to_set", None)
        if pending and pending in SUPPORTED_LANGUAGES:
            response.set_cookie(
                COOKIE_NAME,
                pending,
                max_age=COOKIE_MAX_AGE,
                httponly=False,
                samesite="Lax",
                secure=request.is_secure,
            )
        return response

    @app.context_processor
    def _inject_i18n() -> dict[str, Any]:
        return {
            "t": translate,
            "lang": get_language(),
            "lang_name": LANGUAGE_NATIVE.get(get_language(), "English"),
            "language_options": language_options(),
            "supported_languages": SUPPORTED_LANGUAGES,
        }

    app.jinja_env.globals["t"] = translate
    app.jinja_env.globals["has_translation"] = has_translation


def remember_language(value: str) -> str:
    """Simpan pilihan bahasa untuk ditulis pada respons berikutnya."""
    code = normalize_language(value) or DEFAULT_LANGUAGE
    g.lang_to_set = code
    g.lang = code
    return code


def attach_language_cookie(response: Any, value: str) -> Any:
    """Pasang cookie bahasa langsung pada objek respons (mis. hasil redirect)."""
    code = normalize_language(value) or DEFAULT_LANGUAGE
    response.set_cookie(
        COOKIE_NAME,
        code,
        max_age=COOKIE_MAX_AGE,
        httponly=False,
        samesite="Lax",
        secure=request.is_secure,
    )
    return response


# ---------------------------------------------------------------------------
# Render hasil scanner (kunci -> teks) dalam bahasa tertentu
# ---------------------------------------------------------------------------
def render_finding(draft: Any, lang: str | None = None) -> dict[str, str]:
    """Ubah FindingDraft menjadi teks siap simpan/tampil.

    Memakai kunci katalog ``check.<id>.find.<variant>.*``; bila kunci tidak
    ditemukan, teks cadangan (fallback) yang dipakai.
    """
    language = lang or DEFAULT_LANGUAGE
    title = translate_with_fallback(
        draft.title_key, draft.title_fallback or draft.variant, language, **(draft.params or {})
    )
    description = translate_with_fallback(
        draft.description_key, draft.description_fallback, language, **(draft.params or {})
    )
    recommendation = translate_with_fallback(
        draft.recommendation_key, draft.recommendation_fallback, language, **(draft.params or {})
    )
    return {
        "title": title,
        "description": description,
        "recommendation": recommendation,
        "title_key": draft.title_key,
        "description_key": draft.description_key,
        "recommendation_key": draft.recommendation_key,
        "params": draft.params or {},
    }


def render_summary(outcome: Any, lang: str | None = None) -> str:
    """Teks ringkasan sebuah CheckOutcome sesuai bahasa."""
    language = lang or DEFAULT_LANGUAGE
    key = getattr(outcome, "summary_key", "") or ""
    params = getattr(outcome, "summary_params", None) or {}
    fallback = getattr(outcome, "summary", "") or ""
    if not key:
        return fallback
    return translate_with_fallback(key, fallback or key, language, **params)


def check_label(check_id: str, lang: str | None = None) -> str:
    """Nama modul pemeriksaan yang sudah diterjemahkan."""
    return translate(f"check.{check_id}.name", lang)


def check_description(check_id: str, lang: str | None = None) -> str:
    return translate(f"check.{check_id}.description", lang)
