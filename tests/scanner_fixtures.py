"""Fixture bersama untuk menguji modul scanner tanpa jaringan nyata.

``MockProbe`` meniru ``HttpProbe``: mencatat request dan mengembalikan
respons palsu berdasarkan aturan (URL substring -> respons). Respons palsu
memiliki atribut minimum yang dipakai check: status_code, url, text, content,
headers, history.
"""

from __future__ import annotations

from typing import Any, Callable

from app.scanner.probe import CheckContext


class FakeResponse:
    def __init__(
        self,
        status: int = 200,
        text: str = "",
        headers: dict[str, str] | None = None,
        url: str = "https://example.com/",
        content: bytes | None = None,
    ):
        self.status_code = status
        self.url = url
        self.text = text
        self._content = content if content is not None else text.encode("utf-8")
        self.headers = headers or {}
        self.history: list[Any] = []
        self.encoding = "utf-8"

    @property
    def content(self) -> bytes:
        return self._content


class MockProbe:
    """Probe tiruan: aturan berbasis (method, url) -> FakeResponse."""

    def __init__(
        self, routes: Callable[[str, str], FakeResponse | None] | None = None, default: FakeResponse | None = None
    ):
        self.routes = routes
        self.default = default or FakeResponse(404, "not found", {"Content-Type": "text/html"})
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((method.upper(), url))
        if self.routes is not None:
            result = self.routes(method.upper(), url)
            if result is not None:
                return result
        return self.default

    def get(self, url: str, **kwargs: Any):
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any):
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any):
        return self.request("OPTIONS", url, **kwargs)

    def post(self, url: str, **kwargs: Any):
        return self.request("POST", url, **kwargs)


def make_context(routes, url: str = "https://example.com/", config: dict[str, Any] | None = None) -> CheckContext:
    """Buat CheckContext dengan MockProbe terpasang."""
    site = {"id": 1, "name": "Test", "url": url, "host": url.split("//")[-1].split("/")[0]}
    cfg = {"timeout": 2, "max_requests": 100, "ports": [80], "extra_paths": [], "checks": {}, **(config or {})}
    ctx = CheckContext(site, cfg, lambda *a, **k: None)
    ctx.probe = MockProbe(routes)
    return ctx
