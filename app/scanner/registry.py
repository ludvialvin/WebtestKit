"""Registry pengecekan & pengelolaan konfigurasi scan."""

from __future__ import annotations

import copy
from typing import Any

from .models import CheckSpec

CHECKS: list[CheckSpec] = []

DEFAULT_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    993,
    995,
    1433,
    1521,
    2049,
    2375,
    3000,
    3306,
    3389,
    5432,
    5900,
    6379,
    8000,
    8080,
    8443,
    9200,
    11211,
    27017,
]

DEFAULT_USER_AGENT = "Aegira/1.0 (authorized-security-assessment)"

DEFAULT_CONFIG: dict[str, Any] = {
    "timeout": 8,
    "max_requests": 150,
    "user_agent": DEFAULT_USER_AGENT,
    "verify_tls": False,
    "ports": list(DEFAULT_PORTS),
    "extra_paths": [],
    "checks": {},
    # Cakupan crawler & kedalaman pengujian injeksi (angka lebih besar = lebih lambat)
    "crawl_depth": 2,
    "crawl_max_urls": 40,
    "max_payloads_per_param": 6,
    "active_injection": True,
    # Autentikasi opsional: {"Header": "nilai"} dan/atau string cookie
    "auth_headers": {},
    "auth_cookie": "",
}


def register(
    check_id: str,
    name: str,
    category: str,
    description: str,
    weight: float = 1.0,
    default_enabled: bool = True,
):
    """Dekorator untuk mendaftarkan fungsi pengecekan."""

    def decorator(func):
        CHECKS.append(
            CheckSpec(
                id=check_id,
                name=name,
                category=category,
                description=description,
                weight=float(weight),
                default_enabled=bool(default_enabled),
                func=func,
            )
        )
        return func

    return decorator


def get_checks() -> list[CheckSpec]:
    return list(CHECKS)


def get_check(check_id: str) -> CheckSpec | None:
    for spec in CHECKS:
        if spec.id == check_id:
            return spec
    return None


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, num))


def sanitize_ports(raw: Any) -> list[int]:
    ports: list[int] = []
    if isinstance(raw, str):
        raw = raw.replace(";", ",").replace(" ", ",").split(",")
    if isinstance(raw, (list, tuple)):
        for item in raw:
            try:
                port = int(str(item).strip())
            except (TypeError, ValueError):
                continue
            if 1 <= port <= 65535 and port not in ports:
                ports.append(port)
    return ports


def sanitize_extra_paths(raw: Any) -> list[str]:
    items: list[str] = []
    if isinstance(raw, str):
        raw = raw.splitlines()
    if isinstance(raw, (list, tuple)):
        for line in raw:
            path = str(line).strip()
            if not path:
                continue
            if not path.startswith("/"):
                path = "/" + path
            if len(path) > 200 or path in items:
                continue
            if any(ch in path for ch in (" ", "\t", "\r", "\n")):
                continue
            items.append(path)
    return items[:40]


def default_config() -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["ports"] = list(DEFAULT_PORTS)
    cfg["extra_paths"] = []
    cfg["checks"] = {spec.id: spec.default_enabled for spec in CHECKS}
    return cfg


def merge_config(raw: Any) -> dict[str, Any]:
    """Gabungkan konfigurasi tersimpan dengan default (tahan terhadap field hilang)."""
    cfg = default_config()
    if raw is None:
        return cfg
    if isinstance(raw, str):
        import json

        try:
            raw = json.loads(raw or "{}")
        except Exception:
            raw = {}
    if not isinstance(raw, dict):
        return cfg

    cfg["timeout"] = _clamp_int(raw.get("timeout", cfg["timeout"]), cfg["timeout"], 1, 120)
    cfg["max_requests"] = _clamp_int(raw.get("max_requests", cfg["max_requests"]), cfg["max_requests"], 10, 1000)
    user_agent = raw.get("user_agent")
    if isinstance(user_agent, str) and user_agent.strip():
        cfg["user_agent"] = user_agent.strip()[:200]
    cfg["verify_tls"] = bool(raw.get("verify_tls", False))

    if "ports" in raw:
        ports = sanitize_ports(raw.get("ports"))
        cfg["ports"] = ports or list(DEFAULT_PORTS)
    cfg["extra_paths"] = sanitize_extra_paths(raw.get("extra_paths") or [])
    cfg["crawl_depth"] = _clamp_int(raw.get("crawl_depth", cfg["crawl_depth"]), cfg["crawl_depth"], 0, 4)
    cfg["crawl_max_urls"] = _clamp_int(raw.get("crawl_max_urls", cfg["crawl_max_urls"]), cfg["crawl_max_urls"], 0, 200)
    cfg["max_payloads_per_param"] = _clamp_int(
        raw.get("max_payloads_per_param", cfg["max_payloads_per_param"]), cfg["max_payloads_per_param"], 1, 40
    )
    cfg["active_injection"] = bool(raw.get("active_injection", cfg["active_injection"]))
    cookie = raw.get("auth_cookie")
    if isinstance(cookie, str):
        cfg["auth_cookie"] = cookie.strip()[:4000]
    headers = raw.get("auth_headers")
    if isinstance(headers, dict):
        cfg["auth_headers"] = {str(k)[:100]: str(v)[:2000] for k, v in headers.items() if k}

    saved_checks = raw.get("checks")
    if isinstance(saved_checks, dict):
        for spec in CHECKS:
            if spec.id in saved_checks:
                cfg["checks"][spec.id] = bool(saved_checks[spec.id])
            else:
                # check baru yang belum dikenal konfigurasi lama -> ikut default
                cfg["checks"][spec.id] = spec.default_enabled
    return cfg
