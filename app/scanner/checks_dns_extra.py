"""Pengecekan DNS tingkat lanjut: CAA, DNSSEC, zone transfer (AXFR), subdomain takeover.

Semua pemeriksaan DNS menggunakan resolver sistem/library dnspython dan tidak
melakukan eksploitasi. Pemeriksaan AXFR hanya melaporkan bila server memang
mengizinkan transfer publik.
"""

from __future__ import annotations

from typing import Any

from .http_utils import resolve_ips
from .models import CheckOutcome
from .probe import CheckContext
from .registry import register

# CNAME tujuan layanan yang umum dipakai untuk subdomain takeover.
TAKEOVER_SERVICES = [
    ("github.io", "GitHub Pages"),
    ("herokuapp.com", "Heroku"),
    ("s3.amazonaws.com", "Amazon S3"),
    ("cloudfront.net", "CloudFront"),
    ("azurewebsites.net", "Azure"),
    ("appspot.com", "Google App Engine"),
    ("netlify.app", "Netlify"),
    ("vercel.app", "Vercel"),
    ("wordpress.com", "WordPress.com"),
    ("herokudns.com", "Heroku DNS"),
    ("trafficmanager.net", "Azure Traffic Manager"),
    ("fastly.net", "Fastly"),
]

SUBDOMAIN_WORDS = [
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
]


def _resolver(timeout: int):
    import dns.resolver

    r = dns.resolver.Resolver()
    r.lifetime = max(2, min(timeout, 6))
    r.timeout = max(2, min(timeout, 4))
    return r


def _domain_for(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


@register(
    "dns_caa",
    "CAA Record",
    "infra",
    "Memeriksa record CAA yang membatasi otoritas penerbitan sertifikat domain.",
    weight=1,
)
def dns_caa(ctx: CheckContext) -> CheckOutcome:

    resolver = _resolver(ctx.timeout)
    values: list[str] = []
    try:
        answers = resolver.resolve(ctx.host, "CAA")
        values = [str(a).strip() for a in answers]
    except Exception:
        values = []
    details = {"host": ctx.host, "records": values}
    if not values:
        ctx.finding("caa_missing", "low", params={"host": ctx.host}, confidence="medium")
        return ctx.outcome("warn", 65, "check_summary.caa_missing", {}, details)
    # CAA tanpa iodef umum tapi bukan masalah besar
    has_iodef = any("iodef" in v.lower() for v in values)
    details["has_iodef"] = has_iodef
    return ctx.outcome("pass", 100, "check_summary.caa_present", {"count": len(values)}, details)


@register(
    "dnssec",
    "DNSSEC",
    "infra",
    "Memeriksa apakah domain mengaktifkan DNSSEC (record DS/DNSKEY).",
    weight=1,
)
def dnssec(ctx: CheckContext) -> CheckOutcome:

    resolver = _resolver(ctx.timeout)
    details: dict[str, Any] = {"host": ctx.host, "dnssec": False}
    has_dnskey = False
    try:
        answers = resolver.resolve(ctx.host, "DNSKEY")
        has_dnskey = len(list(answers)) > 0
        details["dnskey_count"] = len(list(answers))
    except Exception as exc:
        details["dnskey_error"] = type(exc).__name__

    # Periksa DS pada zona induk (parent domain)
    parent = _domain_for(ctx.host).split(".")
    ds_found = False
    for i in range(1, len(parent) - 1):
        zone = ".".join(parent[i:])
        try:
            answers = resolver.resolve(zone, "DS")
            if len(list(answers)) > 0:
                ds_found = True
                details["ds_zone"] = zone
                break
        except Exception:
            continue

    details["ds_found"] = ds_found
    details["dnssec"] = has_dnskey and ds_found
    if details["dnssec"]:
        return ctx.outcome("pass", 100, "check_summary.dnssec_enabled", {}, details)
    ctx.finding("dnssec_missing", "low", params={"host": ctx.host}, confidence="medium")
    return ctx.outcome("warn", 70, "check_summary.dnssec_missing", {}, details)


@register(
    "dns_zone_transfer",
    "DNS Zone Transfer (AXFR)",
    "infra",
    "Menguji apakah name server domain mengizinkan transfer zona penuh (AXFR) ke publik.",
    weight=1.5,
)
def dns_zone_transfer(ctx: CheckContext) -> CheckOutcome:
    import dns.resolver

    if not ctx.host or "." not in ctx.host:
        return ctx.outcome("info", None, "check_summary.dns_skipped", {}, {"host": ctx.host})
    resolver = _resolver(ctx.timeout)
    domain = _domain_for(ctx.host)
    nameservers: list[str] = []
    try:
        answers = resolver.resolve(domain, "NS")
        nameservers = [str(a).strip(" .") for a in answers][:4]
    except Exception as exc:
        return ctx.outcome("info", None, "check_summary.dns_skipped", {"error": str(exc)}, {"domain": domain})

    details: dict[str, Any] = {"domain": domain, "nameservers": nameservers, "vulnerable": []}
    try:
        import dns.query
        import dns.zone
    except Exception:
        return ctx.outcome("info", None, "check_summary.dns_skipped", {}, details)

    for ns in nameservers:
        try:
            ips = resolve_ips(ns)
            if not ips:
                continue
            xfr = dns.query.xfr(ips[0], domain, timeout=max(2, min(ctx.timeout, 5)), lifetime=6)
            zone = dns.zone.from_xfr(xfr)
            records = len(zone.nodes)
            details["vulnerable"].append({"ns": ns, "records": records})
        except Exception:
            continue

    if details["vulnerable"]:
        for hit in details["vulnerable"]:
            ctx.finding(
                "axfr_open",
                "high",
                params={"ns": hit["ns"], "domain": domain, "records": hit["records"]},
                evidence=f"AXFR ke {hit['ns']} berhasil, {hit['records']} node",
                confidence="high",
            )
        return ctx.outcome("fail", 20, "check_summary.axfr_open", {"count": len(details["vulnerable"])}, details)
    return ctx.outcome("pass", 100, "check_summary.axfr_closed", {}, details)


@register(
    "subdomain_takeover",
    "Subdomain Takeover (CNAME)",
    "network",
    "Mendeteksi subdomain yang CNAME-nya menunjuk layanan tertunda sehingga berisiko diambil alih.",
    weight=2,
)
def subdomain_takeover(ctx: CheckContext) -> CheckOutcome:

    if not ctx.host or "." not in ctx.host:
        return ctx.outcome("info", None, "check_summary.dns_skipped", {}, {"host": ctx.host})
    resolver = _resolver(ctx.timeout)
    domain = _domain_for(ctx.host)
    candidates = [f"{w}.{domain}" for w in SUBDOMAIN_WORDS]
    findings_count = 0
    checked = 0
    details: dict[str, Any] = {"domain": domain, "checked": 0, "dangling": []}

    for name in candidates:
        checked += 1
        try:
            answers = resolver.resolve(name, "CNAME")
            cnames = [str(a).rstrip(".") for a in answers]
        except Exception:
            continue
        for cname in cnames:
            service = None
            for suffix, label in TAKEOVER_SERVICES:
                if cname.endswith(suffix):
                    service = label
                    break
            if service is None:
                continue
            # apakah target CNAME masih ter-resolve? Jika tidak, kemungkinan dangling
            try:
                resolver.resolve(cname, "A")
                resolved = True
            except Exception:
                resolved = False
            if not resolved:
                findings_count += 1
                details["dangling"].append({"subdomain": name, "cname": cname, "service": service})
                ctx.finding(
                    "dangling_cname",
                    "high",
                    params={"subdomain": name, "cname": cname, "service": service},
                    evidence=f"{name} CNAME {cname} ({service}) tidak dapat di-resolve",
                    confidence="medium",
                )
    details["checked"] = checked
    if findings_count:
        return ctx.outcome("fail", 25, "check_summary.takeover_found", {"count": findings_count}, details)
    return ctx.outcome("pass", 100, "check_summary.takeover_none", {"count": checked}, details)
