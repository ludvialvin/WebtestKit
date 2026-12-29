#!/usr/bin/env python3
"""Ubah kelas Tailwind bertema gelap menjadi pasangan terang + `dark:`.

Template lama ditulis untuk tema gelap. Skrip ini menjadikan kelas terang
sebagai default dan mempertahankan tampilan lama lewat varian `dark:`.
Dipakai sekali saat migrasi tema; aman dijalankan ulang (idempoten).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# token lama -> (kelas terang, varian gelap)
NEUTRAL = {
    "bg-slate-950": ("bg-white", "dark:bg-slate-950"),
    "bg-slate-950/85": ("bg-white/85", "dark:bg-slate-950/85"),
    "bg-slate-950/80": ("bg-white/85", "dark:bg-slate-950/80"),
    "bg-slate-950/70": ("bg-slate-50", "dark:bg-slate-950/70"),
    "bg-slate-950/60": ("bg-white", "dark:bg-slate-950/60"),
    "bg-slate-900": ("bg-white", "dark:bg-slate-900"),
    "bg-slate-900/70": ("bg-white/90", "dark:bg-slate-900/70"),
    "bg-slate-900/60": ("bg-white/80", "dark:bg-slate-900/60"),
    "bg-slate-900/50": ("bg-slate-50", "dark:bg-slate-900/50"),
    "bg-slate-900/40": ("bg-slate-50/80", "dark:bg-slate-900/40"),
    "bg-slate-800": ("bg-slate-100", "dark:bg-slate-800"),
    "bg-slate-800/70": ("bg-slate-100", "dark:bg-slate-800/70"),
    "bg-slate-800/60": ("bg-slate-100", "dark:bg-slate-800/60"),
    "bg-slate-800/50": ("bg-slate-100", "dark:bg-slate-800/50"),
    "bg-slate-700": ("bg-slate-200", "dark:bg-slate-700"),
    "bg-slate-700/60": ("bg-slate-200", "dark:bg-slate-700/60"),
    "border-slate-800": ("border-slate-200", "dark:border-slate-800"),
    "border-slate-700": ("border-slate-300", "dark:border-slate-700"),
    "border-slate-600": ("border-slate-300", "dark:border-slate-600"),
    "divide-slate-800": ("divide-slate-200", "dark:divide-slate-800"),
    "text-white": ("text-slate-900", "dark:text-white"),
    "text-slate-100": ("text-slate-900", "dark:text-slate-100"),
    "text-slate-200": ("text-slate-800", "dark:text-slate-200"),
    "text-slate-300": ("text-slate-700", "dark:text-slate-300"),
    "text-slate-400": ("text-slate-600", "dark:text-slate-400"),
    "text-slate-600": ("text-slate-500", "dark:text-slate-600"),
    "text-slate-800": ("text-slate-200", "dark:text-slate-800"),
}

ACCENT_TEXT = {
    "text-sky-100": ("text-sky-800", "dark:text-sky-100"),
    "text-sky-200": ("text-sky-700", "dark:text-sky-200"),
    "text-sky-300": ("text-sky-700", "dark:text-sky-300"),
    "text-sky-400": ("text-sky-600", "dark:text-sky-400"),
    "text-cyan-100": ("text-cyan-800", "dark:text-cyan-100"),
    "text-cyan-200": ("text-cyan-700", "dark:text-cyan-200"),
    "text-cyan-300": ("text-cyan-700", "dark:text-cyan-300"),
    "text-cyan-400": ("text-cyan-600", "dark:text-cyan-400"),
    "text-red-200": ("text-red-700", "dark:text-red-200"),
    "text-red-300": ("text-red-700", "dark:text-red-300"),
    "text-red-400": ("text-red-600", "dark:text-red-400"),
    "text-emerald-200": ("text-emerald-700", "dark:text-emerald-200"),
    "text-emerald-300": ("text-emerald-700", "dark:text-emerald-300"),
    "text-emerald-400": ("text-emerald-600", "dark:text-emerald-400"),
    "text-amber-200": ("text-amber-800", "dark:text-amber-200"),
    "text-amber-300": ("text-amber-700", "dark:text-amber-300"),
    "text-orange-300": ("text-orange-600", "dark:text-orange-300"),
    "text-indigo-300": ("text-indigo-600", "dark:text-indigo-300"),
    "text-violet-300": ("text-violet-600", "dark:text-violet-300"),
    "text-slate-300": ("text-slate-700", "dark:text-slate-300"),
    "text-slate-400": ("text-slate-600", "dark:text-slate-400"),
}

MAPPING = {**NEUTRAL, **ACCENT_TEXT}

# Atribut kelas yang berisi tombol/gradien: teks harus tetap putih.
BUTTON_MARKERS = (
    "from-sky-500",
    "from-sky-400",
    "from-red-600",
    "bg-sky-500 ",
    "bg-sky-500/15",
    "from-cyan-400",
    "bg-indigo-500",
    "text-white",
)


def transform_class_list(classes: str) -> str:
    tokens = classes.split()
    is_colored_surface = any(
        marker in classes
        for marker in (
            "from-sky-500",
            "from-sky-400",
            "from-red-600",
            "from-cyan-400",
            "bg-gradient-to-r",
            "bg-gradient-to-br",
        )
    )
    out: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        light, dark = MAPPING.get(token, (None, None))
        if light is None:
            if token not in seen:
                out.append(token)
                seen.add(token)
            continue
        if token.startswith("text-white") and is_colored_surface:
            # label tombol di atas gradien tetap putih pada kedua tema
            if token not in seen:
                out.append("text-white")
                seen.add(token)
            continue
        for cls in (light, dark):
            if cls not in seen:
                out.append(cls)
                seen.add(cls)
    return " ".join(out)


CLASS_ATTR_RE = re.compile(r'class="([^"]*)"')
QUOTED_STRING_RE = re.compile(r'"(bg-[^"]{4,300})"')


def transform_html(text: str) -> str:
    def repl(match: re.Match) -> str:
        return 'class="' + transform_class_list(match.group(1)) + '"'

    return CLASS_ATTR_RE.sub(repl, text)


def transform_python_strings(text: str) -> str:
    """Badge Tailwind di constants.py berbentuk string biasa."""

    def repl(match: re.Match) -> str:
        value = match.group(1)
        if "bg-" not in value and "text-" not in value:
            return match.group(0)
        return '"' + transform_class_list(value) + '"'

    return QUOTED_STRING_RE.sub(repl, text)


def main() -> int:
    changed: list[str] = []
    for path in sorted(ROOT.glob("app/templates/*.html")):
        original = path.read_text(encoding="utf-8")
        updated = transform_html(original)
        if updated != original:
            path.write_text(updated, encoding="utf-8")
            changed.append(path.name)

    constants = ROOT / "app/constants.py"
    original = constants.read_text(encoding="utf-8")
    updated = transform_python_strings(original)
    if updated != original:
        constants.write_text(updated, encoding="utf-8")
        changed.append("constants.py")

    print("diubah:", ", ".join(changed) or "(tidak ada)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
