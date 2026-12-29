"""Pengecekan kategori infra & network: TLS, DNS, SPF/DMARC, port, subdomain."""

from __future__ import annotations

import concurrent.futures
import datetime
import socket
import ssl
from typing import Any

from .http_utils import resolve_ips
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register


@register(
    "tls_certificate",
    "Sertifikat TLS",
    "infra",
    "Memeriksa masa berlaku, penerbit, dan kecocokan hostname sertifikat TLS target HTTPS.",
    weight=2,
)
def tls_certificate(ctx: CheckContext) -> CheckOutcome:
    if ctx.scheme != "https":
        return ctx.outcome("info", None, "check_summary.tls_skipped", {}, {"scheme": ctx.scheme})
    port = ctx.port or 443
    try:
        ctx_ssl = ssl.create_default_context()
        ctx_ssl.check_hostname = False
        ctx_ssl.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ctx.host, port), timeout=ctx.timeout) as sock:
            with ctx_ssl.wrap_socket(sock, server_hostname=ctx.host) as tls:
                der = tls.getpeercert(binary_form=True)
                proto = tls.version() or ""
    except Exception as exc:
        ctx.finding(
            "unreachable",
            "high",
            params={"host": ctx.host, "port": port, "error": str(exc)},
            confidence="high",
        )
        return ctx.outcome(
            "fail",
            0,
            "check_summary.tls_error",
            {"error": str(exc)},
            {"host": ctx.host, "port": port, "error": str(exc)},
        )

    cert_info: dict[str, Any] = {"protocol": proto, "port": port}
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        cert_info.update(
            {
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "not_before": cert.not_valid_before_utc.isoformat(),
                "not_after": cert.not_valid_after_utc.isoformat(),
                "serial": format(cert.serial_number, "x"),
            }
        )
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            cert_info["san"] = san.value.get_values_for_type(x509.DNSName)[:20]
        except Exception:
            cert_info["san"] = []
    except Exception as exc:
        cert_info["parse_error"] = str(exc)

    now = datetime.datetime.now(datetime.timezone.utc)
    if "not_after" in cert_info:
        not_after = datetime.datetime.fromisoformat(cert_info["not_after"])
        days_left = (not_after - now).days
        cert_info["days_left"] = days_left
        if days_left < 0:
            ctx.finding(
                "expired",
                "high",
                params={"days": abs(days_left)},
                evidence=f"not_after={cert_info['not_after']}",
                confidence="high",
            )
            return ctx.outcome("fail", 10, "check_summary.tls_expired", {}, cert_info)
        if days_left < 14:
            ctx.finding(
                "expiring",
                "medium",
                params={"days": days_left},
                evidence=f"not_after={cert_info['not_after']}",
                confidence="high",
            )
            return ctx.outcome("warn", 55, "check_summary.tls_expiring", {"days": days_left}, cert_info)
        if days_left < 30:
            return ctx.outcome("warn", 75, "check_summary.tls_expiring", {"days": days_left}, cert_info)

    sans = {s.lower() for s in cert_info.get("san", [])}
    host_ok = ctx.host in sans or any(s.startswith("*.") and ctx.host.endswith(s[1:]) for s in sans)
    if sans and not host_ok:
        ctx.finding(
            "hostname",
            "medium",
            params={"host": ctx.host, "sans": ", ".join(sorted(sans)[:5])},
            confidence="medium",
        )
        return ctx.outcome("warn", 60, "check_summary.tls_hostname", {}, cert_info)
    return ctx.outcome(
        "pass",
        100,
        "check_summary.tls_valid",
        {"days": cert_info.get("days_left", "?"), "proto": proto},
        cert_info,
    )


@register(
    "dns_records",
    "Pemeriksaan DNS",
    "infra",
    "Mengambil record A/AAAA, NS, dan MX untuk memetakan infrastruktur domain.",
    weight=1.5,
)
def dns_records(ctx: CheckContext) -> CheckOutcome:
    import dns.resolver

    details: dict[str, Any] = {"host": ctx.host}
    records: dict[str, Any] = {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = min(ctx.timeout, 6)
    resolver.timeout = min(ctx.timeout, 4)
    for rtype in ("A", "AAAA", "NS", "MX", "TXT"):
        try:
            answers = resolver.resolve(ctx.host, rtype)
            values = [str(rdata).strip() for rdata in answers]
            records[rtype] = values[:10]
        except Exception as exc:
            records[rtype] = []
            if rtype == "A":
                details["a_error"] = type(exc).__name__
    records["A"] = (
        list(dict.fromkeys(records.get("A", []) + resolve_ips(ctx.host))) if not records.get("A") else records["A"]
    )
    details["records"] = records

    spf = [v for v in records.get("TXT", []) if "v=spf1" in v.lower()]
    details["spf"] = spf
    if not records.get("A") and not records.get("AAAA"):
        ctx.finding("no_records", "medium", params={"host": ctx.host}, confidence="medium")
        return ctx.outcome("fail", 25, "check_summary.dns_no_a", {}, details)
    if not spf:
        ctx.finding("no_spf", "low", confidence="medium")
    score = 100 if spf else 80
    return ctx.outcome(
        "pass" if spf else "info",
        score,
        "check_summary.dns_summary",
        {"a": len(records.get("A", [])), "ns": len(records.get("NS", [])), "mx": len(records.get("MX", []))},
        details,
    )


@register(
    "email_dmarc",
    "DMARC",
    "infra",
    "Memeriksa keberadaan record DMARC pada _dmarc.domain.",
    weight=1,
)
def email_dmarc(ctx: CheckContext) -> CheckOutcome:
    import dns.resolver

    name = "_dmarc." + ctx.host
    resolver = dns.resolver.Resolver()
    resolver.lifetime = min(ctx.timeout, 6)
    resolver.timeout = min(ctx.timeout, 4)
    values: list[str] = []
    try:
        values = [str(rdata).strip().strip('"') for rdata in resolver.resolve(name, "TXT")]
    except Exception:
        values = []
    details = {"record_name": name, "records": values}
    if not values:
        ctx.finding("missing", "low", confidence="medium")
        return ctx.outcome("warn", 60, "check_summary.dmarc_missing", {}, details)
    policy = ""
    for v in values:
        if "v=dmarc1" in v.lower():
            for part in v.split(";"):
                if part.strip().lower().startswith("p="):
                    policy = part.strip()[2:].strip()
    details["policy"] = policy
    if policy in ("none", ""):
        return ctx.outcome("warn", 75, "check_summary.dmarc_policy", {"policy": policy or "none"}, details)
    return ctx.outcome("pass", 100, "check_summary.dmarc_policy", {"policy": policy}, details)


@register(
    "open_ports",
    "Pemindaian Port Terbuka",
    "network",
    "Mencoba koneksi TCP ke daftar port umum yang dikonfigurasi dan melaporkan port yang terbuka.",
    weight=2,
)
def open_ports(ctx: CheckContext) -> CheckOutcome:
    ips = resolve_ips(ctx.host)
    target_host = ctx.host
    ports = ctx.config.get("ports") or []
    ports = [p for p in ports if isinstance(p, int)][:60]
    if not ports:
        return ctx.outcome("info", None, "check_summary.ports_skipped", {}, {"ports": []})
    if not target_host:
        return ctx.outcome("error", None, "check_summary.fetch_failed", {"error": "unknown host"}, {})

    open_ports_found: list[int] = []
    closed_count = 0

    def try_port(port: int) -> tuple[int, bool]:
        try:
            with socket.create_connection((target_host, port), timeout=min(ctx.timeout, 3)):
                return port, True
        except OSError:
            return port, False

    workers = min(24, max(4, len(ports)))
    timeout = max(1.0, min(ctx.timeout, 3))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(try_port, p) for p in ports]
        for fut in concurrent.futures.as_completed(futures):
            port, is_open = fut.result()
            if is_open:
                open_ports_found.append(port)
            else:
                closed_count += 1

    open_ports_found.sort()
    expected = {80, 443, ctx.port or (443 if ctx.scheme == "https" else 80)}
    risky_ports = [p for p in open_ports_found if p not in expected]
    risky_known = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        27017: "MongoDB",
        11211: "Memcached",
        3389: "RDP",
        5900: "VNC",
        2375: "Docker API (tanpa TLS)",
        9200: "Elasticsearch",
        445: "SMB",
        1433: "MSSQL",
        1521: "Oracle",
        2049: "NFS",
        110: "POP3",
        143: "IMAP",
        53: "DNS",
        3000: "Dev server",
        8000: "HTTP alternatif",
        8080: "HTTP alternatif",
        8443: "HTTPS alternatif",
        993: "IMAPS",
        995: "POP3S",
    }
    details = {
        "host": target_host,
        "ip": ips[:3],
        "scanned": len(ports),
        "open": open_ports_found,
        "risky": [{"port": p, "service": risky_known.get(p, "tidak dikenal")} for p in risky_ports],
        "closed_count": closed_count,
    }
    for port in risky_ports:
        service = risky_known.get(port, "layanan tidak dikenal")
        severity = "medium"
        if port in (23, 2375, 6379, 27017, 11211, 9200, 3389, 5900):
            severity = "high"
        ctx.finding(
            "open",
            severity,
            params={"port": port, "service": service},
            evidence=f"TCP connection to {target_host}:{port} succeeded (timeout {timeout:.0f}s)",
            location=f"tcp://{target_host}:{port}",
            confidence="medium" if port not in (80, 443, 8080, 8443) else "low",
        )
    ports_text = ", ".join(map(str, open_ports_found))
    if risky_ports:
        return ctx.outcome(
            "warn",
            55,
            "check_summary.ports_open",
            {"count": len(open_ports_found), "ports": ports_text},
            details,
        )
    if open_ports_found:
        return ctx.outcome("pass", 95, "check_summary.ports_ok", {"ports": ports_text}, details)
    return ctx.outcome("pass", 85, "check_summary.ports_none", {}, details)


@register(
    "subdomain_enum",
    "Enumerasi Subdomain (DNS)",
    "network",
    "Mencoba daftar subdomain umum via DNS publik untuk menemukan permukaan serangan tambahan.",
    weight=1,
    default_enabled=True,
)
def subdomain_enum(ctx: CheckContext) -> CheckOutcome:
    import dns.resolver

    words = [
        "www",
        "api",
        "mail",
        "dev",
        "staging",
        "test",
        "admin",
        "portal",
        "cdn",
        "app",
        "beta",
        "vpn",
        "ftp",
        "m",
        "shop",
        "blog",
    ]
    if ctx.host == "" or "." not in ctx.host:
        return ctx.outcome("info", None, "check_summary.fetch_failed", {"error": "non-public host"}, {"host": ctx.host})
    domain = ctx.host[4:] if ctx.host.startswith("www.") else ctx.host
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3
    resolver.timeout = 2
    found: list[dict[str, Any]] = []

    def query(word: str):
        name = f"{word}.{domain}"
        try:
            answers = resolver.resolve(name, "A")
            return name, [str(a) for a in answers][:3]
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for result in pool.map(query, words):
            if result:
                found.append({"subdomain": result[0], "ips": result[1]})

    details = {"domain": domain, "tested": len(words), "found": found}
    if found:
        ctx.finding(
            "found",
            "info",
            params={"count": len(found), "domain": domain},
            evidence=", ".join(f["subdomain"] for f in found[:12]),
            confidence="high",
        )
        return ctx.outcome("info", 90, "check_summary.subdomains_found", {"count": len(found)}, details)
    return ctx.outcome("pass", 100, "check_summary.subdomains_none", {}, details)
