"""Context dan helper HTTP untuk pengecekan."""

from __future__ import annotations

import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse

import requests

from .models import FindingDraft


class ProbeLimitExceeded(Exception):
    """Dilempar ketika jumlah request per scan melebihi batas."""


class HttpProbe:
    """Session HTTP dengan batas request dan timeout terpusat."""

    def __init__(self, config: dict[str, Any], log: Callable[[str, str], None] | None = None):
        self.config = config
        self.timeout = int(config.get("timeout", 8))
        self.max_requests = int(config.get("max_requests", 150))
        self.verify = bool(config.get("verify_tls", False))
        self.log = log
        self.count = 0
        self.lock = threading.Lock()

        self.session = requests.Session()
        self.session.max_redirects = 5
        # Header autentikasi kustom (mis. Authorization: Bearer ...)
        auth_headers = config.get("auth_headers") or {}
        if isinstance(auth_headers, dict):
            self.session.headers.update({str(k): str(v) for k, v in auth_headers.items()})
        # Cookie sesi untuk scan terautentikasi (format "a=1; b=2")
        for part in str(config.get("auth_cookie") or "").split(";"):
            if "=" in part:
                name, _, value = part.strip().partition("=")
                if name:
                    self.session.cookies.set(name, value)
        self.session.headers.update(
            {
                "User-Agent": config.get("user_agent", "Aegira/1.0"),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
                "Accept-Language": "id,en;q=0.8",
            }
        )
        if not self.verify:
            try:
                from urllib3.exceptions import InsecureRequestWarning

                requests.packages.urllib3.disable_warnings(InsecureRequestWarning)  # type: ignore[attr-defined]
            except Exception:
                pass

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        with self.lock:
            if self.count >= self.max_requests:
                raise ProbeLimitExceeded(f"Batas {self.max_requests} request per pemindaian tercapai")
            self.count += 1
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("verify", self.verify)
        kwargs.setdefault("allow_redirects", True)
        return self.session.request(method.upper(), url, **kwargs)

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("OPTIONS", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("POST", url, **kwargs)


class CheckContext:
    """State bersama selama satu pemindaian berjalan."""

    def __init__(
        self,
        site: dict[str, Any],
        config: dict[str, Any],
        log: Callable[[str, str], None],
        scan_id: int | None = None,
    ):
        self.site = site
        self.config = config
        self.scan_id = scan_id
        self.log_fn = log
        self.url: str = site["url"]
        parsed = urlparse(self.url)
        self.scheme: str = (parsed.scheme or "https").lower()
        self.host: str = (parsed.hostname or "").lower()
        self.port: int | None = parsed.port
        self.base: str = f"{parsed.scheme}://{parsed.netloc}"
        self.timeout: int = int(config.get("timeout", 8))
        self.probe = HttpProbe(config, log)
        self.prefetch: requests.Response | None = None
        self.prefetch_error: str | None = None
        self.prefetch_ms: int | None = None
        self._soup = None
        self.findings: list[FindingDraft] = []
        self.current_check: str | None = None
        self.started = time.monotonic()

    def log(self, message: str, level: str = "info") -> None:
        self.log_fn(message, level)

    def finding(
        self,
        variant: str,
        severity: str,
        params: dict[str, Any] | None = None,
        evidence: str = "",
        location: str = "",
        confidence: str = "medium",
        category: str | None = None,
        title_fallback: str = "",
        description_fallback: str = "",
        recommendation_fallback: str = "",
    ) -> FindingDraft:
        """Catat temuan memakai kunci terjemahan.

        ``variant`` menentukan kunci ``check.<id>.find.<variant>.*``. Parameter
        dipakai untuk interpolasi placeholder pada teks terjemahan.
        """
        if category is None:
            from .registry import get_check

            spec = get_check(self.current_check or "")
            category = spec.category if spec else "recon"
        draft = FindingDraft(
            check_id=self.current_check or "unknown",
            variant=variant,
            category=category,
            severity=severity,
            params=dict(params or {}),
            evidence=evidence,
            location=location or self.url,
            confidence=confidence,
            title_fallback=title_fallback,
            description_fallback=description_fallback,
            recommendation_fallback=recommendation_fallback,
        )
        self.findings.append(draft)
        return draft

    def outcome(
        self,
        status: str,
        score: float | None,
        summary_key: str = "",
        summary_params: dict[str, Any] | None = None,
        details: dict[str, Any] | None = None,
    ):
        """Buat CheckOutcome dengan ringkasan berbasis kunci terjemahan."""
        from .models import CheckOutcome

        return CheckOutcome(
            status=status,
            score=score,
            summary_key=summary_key,
            summary_params=dict(summary_params or {}),
            details=details or {},
        )
