"""Model data untuk hasil pemeriksaan scanner.

Temuan menyimpan **kunci terjemahan** (``*_key``) beserta parameter mentah,
bukan teks jadi. Dengan begitu hasil scan dapat ditampilkan dalam bahasa
Inggris maupun Indonesia tanpa memindai ulang: renderer memanggil
``translate(key, lang, **params)`` menggunakan bahasa aktif saat itu.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class FindingDraft:
    """Temuan dengan teks terlokalisasi berbasis kunci."""

    check_id: str
    variant: str  # nama varian temuan, mis. "missing", "expired"
    category: str
    severity: str  # critical | high | medium | low | info
    params: dict[str, Any] = field(default_factory=dict)
    location: str = ""
    confidence: str = "medium"  # high | medium | low
    # Nilai siap pakai untuk field yang tidak selalu punya kunci terjemahan.
    evidence: str = ""
    # Cadangan bila kunci temuan belum tersedia di katalog (mis. modul baru).
    title_fallback: str = ""
    description_fallback: str = ""
    recommendation_fallback: str = ""

    # ---- kunci katalog -------------------------------------------------
    @property
    def title_key(self) -> str:
        return f"check.{self.check_id}.find.{self.variant}.title"

    @property
    def description_key(self) -> str:
        return f"check.{self.check_id}.find.{self.variant}.desc"

    @property
    def recommendation_key(self) -> str:
        return f"check.{self.check_id}.find.{self.variant}.rec"


@dataclass
class CheckOutcome:
    status: str  # pass | warn | fail | info | error
    score: float | None
    summary: str = ""
    summary_key: str = ""
    summary_params: dict[str, Any] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    findings: list[FindingDraft] = field(default_factory=list)


@dataclass
class CheckSpec:
    id: str
    name: str
    category: str
    description: str
    weight: float
    default_enabled: bool
    func: Callable[..., CheckOutcome]

    @property
    def name_key(self) -> str:
        return f"check.{self.id}.name"

    @property
    def description_key(self) -> str:
        return f"check.{self.id}.description"
