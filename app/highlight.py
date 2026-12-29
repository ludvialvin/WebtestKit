"""Syntax highlighting ringan untuk JSON dan bukti HTTP (tanpa pustaka eksternal).

Menghasilkan HTML yang aman (di-escape) dengan ``<span class="tk-...">``.
Kelas CSS disediakan di template melalui blok ``highlight_css``.
"""

from __future__ import annotations

import json
import re
from html import escape
from typing import Any

from markupsafe import Markup

_TOKEN_RE = re.compile(
    r'(?P<key>"(?:[^"\\]|\\.)*")(?=\s*:)|'
    r'(?P<string>"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')|'
    r"(?P<number>-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|"
    r"(?P<boolean>\b(?:true|false)\b)|"
    r"(?P<null>\bnull\b)|"
    r"(?P<punct>[{}\[\],:])"
)


def _escape_text(text: str) -> str:
    return escape(text, quote=False)


def highlight_json(value: Any) -> Markup:
    """Sorot JSON (dict/list/str) atau string JSON sebagai HTML."""
    if isinstance(value, str):
        try:
            text = json.dumps(json.loads(value), indent=2, ensure_ascii=False)
        except Exception:
            text = value
    else:
        text = json.dumps(value, indent=2, ensure_ascii=False, default=str)
    if len(text) > 12000:
        text = text[:12000] + "\n…"

    parts: list[str] = []
    last = 0
    for match in _TOKEN_RE.finditer(text):
        parts.append(_escape_text(text[last : match.start()]))
        kind = match.lastgroup or ""
        css = {
            "key": "tk-key",
            "string": "tk-string",
            "number": "tk-number",
            "boolean": "tk-boolean",
            "null": "tk-null",
            "punct": "tk-punct",
        }.get(kind, "")
        parts.append(f'<span class="{css}">{_escape_text(match.group(0))}</span>')
        last = match.end()
    parts.append(_escape_text(text[last:]))
    return Markup("".join(parts))


# Pola umum untuk bukti teks/HTTP (baris header, URL, token, angka).
_EVIDENCE_RE = re.compile(
    r"(?P<method>\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b)|"
    r"(?P<status>\bHTTP/\d(?:\.\d)?\s+\d{3}\b)|"
    r'(?P<url>https?://[^\s"\'<>]+)|'
    r"(?P<header>^[A-Za-z][A-Za-z0-9-]+(?=: ))|"
    r"(?P<number>\b\d+(?:\.\d+)?\b)",
    re.MULTILINE,
)


def highlight_evidence(text: str | None) -> Markup:
    """Sorot bukti temuan (baris HTTP, URL, angka) dengan aman."""
    content = text or ""
    if len(content) > 8000:
        content = content[:8000] + "\n…"
    parts: list[str] = []
    last = 0
    for match in _EVIDENCE_RE.finditer(content):
        parts.append(escape(content[last : match.start()], quote=False))
        kind = match.lastgroup or ""
        css = {
            "method": "tk-key",
            "status": "tk-boolean",
            "url": "tk-string",
            "header": "tk-key",
            "number": "tk-number",
        }.get(kind, "")
        parts.append(f'<span class="{css}">{escape(match.group(0), quote=False)}</span>')
        last = match.end()
    parts.append(escape(content[last:], quote=False))
    return Markup("".join(parts))


def register_jinja(app) -> None:
    app.jinja_env.filters["highlight_json"] = highlight_json
    app.jinja_env.filters["highlight_evidence"] = highlight_evidence
