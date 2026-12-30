"""Terjemahan untuk 14 modul pemeriksaan lanjutan (English/Indonesia).

Kunci mengikuti pola yang sama dengan ``checks_catalog.py``:
``check.<id>.name``, ``check.<id>.description``,
``check.<id>.find.<variant>.{title,desc,rec}``, dan ``check_summary.<key>``.
"""

from __future__ import annotations

NEW_CHECKS_CATALOG: dict[str, dict[str, str]] = {
    # ============================================================== DNS ekstra
    "check.dns_caa.name": {"en": "CAA Record", "id": "Record CAA"},
    "check.dns_caa.description": {
        "en": "Checks the CAA record that restricts which CAs may issue certificates.",
        "id": "Memeriksa record CAA yang membatasi otoritas penerbitan sertifikat domain.",
    },
    "check.dns_caa.find.caa_missing.title": {
        "en": "No CAA record for {host}",
        "id": "Record CAA tidak ada untuk {host}",
    },
    "check.dns_caa.find.caa_missing.desc": {
        "en": "Without a CAA record, any certificate authority can issue a certificate for {host}.",
        "id": "Tanpa record CAA, otoritas sertifikat mana pun dapat menerbitkan sertifikat untuk {host}.",
    },
    "check.dns_caa.find.caa_missing.rec": {
        "en": "Add a CAA record listing the allowed certificate authorities.",
        "id": "Tambahkan record CAA yang mencantumkan otoritas sertifikat yang diizinkan.",
    },
    "check.dnssec.name": {"en": "DNSSEC", "id": "DNSSEC"},
    "check.dnssec.description": {
        "en": "Checks whether the domain has DNSSEC enabled (DS and DNSKEY records).",
        "id": "Memeriksa apakah domain mengaktifkan DNSSEC (record DS/DNSKEY).",
    },
    "check.dnssec.find.dnssec_missing.title": {
        "en": "DNSSEC not enabled for {host}",
        "id": "DNSSEC tidak aktif untuk {host}",
    },
    "check.dnssec.find.dnssec_missing.desc": {
        "en": "The domain is not protected by DNSSEC, so DNS answers can be spoofed.",
        "id": "Domain tidak dilindungi DNSSEC, sehingga jawaban DNS dapat dipalsukan.",
    },
    "check.dnssec.find.dnssec_missing.rec": {
        "en": "Enable DNSSEC at the registrar and sign the zone.",
        "id": "Aktifkan DNSSEC di registrar dan tanda tangani zona.",
    },
    "check.dns_zone_transfer.name": {"en": "DNS Zone Transfer (AXFR)", "id": "DNS Zone Transfer (AXFR)"},
    "check.dns_zone_transfer.description": {
        "en": "Tests whether the domain's nameservers allow a public full zone transfer (AXFR).",
        "id": "Menguji apakah name server domain mengizinkan transfer zona penuh (AXFR) ke publik.",
    },
    "check.dns_zone_transfer.find.axfr_open.title": {
        "en": "Zone transfer allowed by {ns} for {domain}",
        "id": "Transfer zona diizinkan oleh {ns} untuk {domain}",
    },
    "check.dns_zone_transfer.find.axfr_open.desc": {
        "en": "The nameserver {ns} returned {records} zone nodes via AXFR, exposing the full DNS record set.",
        "id": "Name server {ns} mengembalikan {records} node zona via AXFR, sehingga seluruh record DNS terekspos.",
    },
    "check.dns_zone_transfer.find.axfr_open.rec": {
        "en": "Restrict AXFR to trusted secondary name servers only.",
        "id": "Batasi AXFR hanya untuk name server sekunder tepercaya.",
    },
    "check.subdomain_takeover.name": {"en": "Subdomain Takeover (CNAME)", "id": "Subdomain Takeover (CNAME)"},
    "check.subdomain_takeover.description": {
        "en": "Detects subdomains whose CNAME points to an unclaimed hosted service, risking takeover.",
        "id": "Mendeteksi subdomain yang CNAME-nya menunjuk layanan tertunda sehingga berisiko diambil alih.",
    },
    "check.subdomain_takeover.find.dangling_cname.title": {
        "en": "Dangling CNAME: {subdomain}",
        "id": "CNAME menggantung: {subdomain}",
    },
    "check.subdomain_takeover.find.dangling_cname.desc": {
        "en": "{subdomain} points to {cname} ({service}) which no longer resolves, allowing potential takeover.",
        "id": "{subdomain} menunjuk {cname} ({service}) yang tidak lagi ter-resolve, sehingga berpotensi diambil alih.",
    },
    "check.subdomain_takeover.find.dangling_cname.rec": {
        "en": "Remove the dangling CNAME or claim the service/resource at the provider.",
        "id": "Hapus CNAME menggantung atau klaim layanan/resource di penyedia tersebut.",
    },
    # ============================================================== web ekstra
    "check.jwt_inspection.name": {"en": "JWTs on the Page", "id": "JWT di Halaman"},
    "check.jwt_inspection.description": {
        "en": "Inspects JWTs found in page content: 'none' algorithm, expiry, and sensitive claims.",
        "id": "Memeriksa JWT yang tampak di halaman: algoritma none, masa berlaku, dan klaim sensitif.",
    },
    "check.jwt_inspection.find.alg_none.title": {
        "en": "JWT uses the 'none' algorithm",
        "id": "JWT memakai algoritma 'none'",
    },
    "check.jwt_inspection.find.alg_none.desc": {
        "en": "A JWT in the page declares alg=none, which disables signature verification.",
        "id": "JWT di halaman mendeklarasikan alg=none, sehingga verifikasi tanda tangan dimatikan.",
    },
    "check.jwt_inspection.find.alg_none.rec": {
        "en": "Reject alg=none on the server and enforce a fixed signing algorithm.",
        "id": "Tolak alg=none di server dan paksa algoritma penandatanganan yang tetap.",
    },
    "check.jwt_inspection.find.no_expiry.title": {"en": "JWT has no expiry claim", "id": "JWT tanpa klaim kedaluwarsa"},
    "check.jwt_inspection.find.no_expiry.desc": {
        "en": "A JWT without an exp claim never expires if leaked.",
        "id": "JWT tanpa klaim exp tidak pernah kedaluwarsa bila bocor.",
    },
    "check.jwt_inspection.find.no_expiry.rec": {
        "en": "Set short-lived exp claims and support token revocation.",
        "id": "Atur klaim exp berumur pendek dan dukung pencabutan token.",
    },
    "check.waf_cdn_detection.name": {"en": "WAF / CDN Detection", "id": "Deteksi WAF / CDN"},
    "check.waf_cdn_detection.description": {
        "en": "Detects the presence of a WAF/CDN from response headers and identifies its type.",
        "id": "Mendeteksi keberadaan WAF/CDN dari header respons dan membedakan jenisnya.",
    },
    "check.waf_cdn_detection.find.no_waf.title": {"en": "No WAF detected", "id": "Tidak ada WAF terdeteksi"},
    "check.waf_cdn_detection.find.no_waf.desc": {
        "en": "No common WAF signature was identified in the response headers.",
        "id": "Tidak ada tanda WAF umum yang teridentifikasi pada header respons.",
    },
    "check.waf_cdn_detection.find.no_waf.rec": {
        "en": "Consider placing a WAF in front of the application to filter common attacks.",
        "id": "Pertimbangkan menempatkan WAF di depan aplikasi untuk menyaring serangan umum.",
    },
    "check.sitemap_crawl.name": {"en": "Sitemap & Internal Links", "id": "Sitemap & Tautan Internal"},
    "check.sitemap_crawl.description": {
        "en": "Reads sitemap.xml and collects internal links to widen the mapping scope.",
        "id": "Membaca sitemap.xml dan mengumpulkan tautan internal untuk memperluas cakupan pemetaan.",
    },
    "check.sitemap_crawl.find.no_sitemap.title": {"en": "No sitemap.xml found", "id": "sitemap.xml tidak ditemukan"},
    "check.sitemap_crawl.find.no_sitemap.desc": {
        "en": "sitemap.xml was not found or contains no locations.",
        "id": "sitemap.xml tidak ditemukan atau tidak memuat lokasi.",
    },
    "check.sitemap_crawl.find.no_sitemap.rec": {
        "en": "Publish a sitemap.xml to help discover all public pages.",
        "id": "Terbitkan sitemap.xml untuk membantu menemukan seluruh halaman publik.",
    },
    "check.cache_headers.name": {
        "en": "Cache Policy on Sensitive Responses",
        "id": "Kebijakan Cache pada Respons Sensitif",
    },
    "check.cache_headers.description": {
        "en": "Checks whether pages that look sensitive carry safe cache instructions.",
        "id": "Memeriksa apakah halaman yang tampak memuat data sensitif diberi instruksi cache yang aman.",
    },
    "check.cache_headers.find.no_cache_control.title": {
        "en": "Sensitive page has no Cache-Control",
        "id": "Halaman sensitif tanpa Cache-Control",
    },
    "check.cache_headers.find.no_cache_control.desc": {
        "en": "A page with login/account content is sent without Cache-Control directives.",
        "id": "Halaman dengan konten login/akun dikirim tanpa direktif Cache-Control.",
    },
    "check.cache_headers.find.no_cache_control.rec": {
        "en": "Send Cache-Control: no-store (or private) for authenticated/sensitive pages.",
        "id": "Kirim Cache-Control: no-store (atau private) untuk halaman terautentikasi/sensitif.",
    },
    "check.cache_headers.find.cache_sensitive.title": {
        "en": "Sensitive page is cacheable",
        "id": "Halaman sensitif dapat di-cache",
    },
    "check.cache_headers.find.cache_sensitive.desc": {
        "en": "The response allows public caching ({cache_control}) on a page that looks sensitive.",
        "id": "Respons mengizinkan cache publik ({cache_control}) pada halaman yang tampak sensitif.",
    },
    "check.cache_headers.find.cache_sensitive.rec": {
        "en": "Use Cache-Control: no-store on sensitive pages.",
        "id": "Gunakan Cache-Control: no-store pada halaman sensitif.",
    },
    "check.host_header_injection.name": {"en": "Host Header Injection", "id": "Host Header Injection"},
    "check.host_header_injection.description": {
        "en": "Tests whether the server trusts an arbitrary Host/X-Forwarded-Host and reflects it.",
        "id": "Menguji apakah server mempercayai header Host/X-Forwarded-Host sembarang dan memantulkannya.",
    },
    "check.host_header_injection.find.reflected.title": {
        "en": "X-Forwarded-Host is reflected",
        "id": "X-Forwarded-Host dipantulkan",
    },
    "check.host_header_injection.find.reflected.desc": {
        "en": "The application echoes an attacker-controlled host value, enabling cache poisoning or password-reset poisoning.",
        "id": "Aplikasi memantulkan nilai host yang dikendalikan penyerang, memungkinkan cache poisoning atau pemulihan password yang dirancang.",
    },
    "check.host_header_injection.find.reflected.rec": {
        "en": "Use an explicit trusted host whitelist and never echo the Host header.",
        "id": "Gunakan whitelist host tepercaya eksplisit dan jangan pernah memantulkan header Host.",
    },
    "check.graphql_introspection.name": {"en": "GraphQL Endpoint", "id": "Endpoint GraphQL"},
    "check.graphql_introspection.description": {
        "en": "Checks whether a /graphql endpoint exposes introspection publicly.",
        "id": "Memeriksa apakah endpoint /graphql mengaktifkan introspection secara publik.",
    },
    "check.graphql_introspection.find.introspection.title": {
        "en": "GraphQL introspection is enabled",
        "id": "Introspection GraphQL aktif",
    },
    "check.graphql_introspection.find.introspection.desc": {
        "en": "A POST to /graphql returned the full __schema, exposing types and queries.",
        "id": "POST ke /graphql mengembalikan __schema lengkap, mengekspos tipe dan query.",
    },
    "check.graphql_introspection.find.introspection.rec": {
        "en": "Disable introspection in production or restrict it to authenticated users.",
        "id": "Matikan introspection di produksi atau batasi hanya untuk pengguna terautentikasi.",
    },
    "check.open_storage_bucket.name": {"en": "Open Storage Bucket", "id": "Bucket Penyimpanan Terbuka"},
    "check.open_storage_bucket.description": {
        "en": "Recognises S3/Azure Blob links on the page and checks whether they are publicly listable.",
        "id": "Mengenali tautan ke bucket S3/Azure Blob pada halaman dan memeriksa apakah dapat diakses publik.",
    },
    "check.open_storage_bucket.find.bucket_open.title": {
        "en": "Publicly listable bucket: {url}",
        "id": "Bucket dapat didaftar publik: {url}",
    },
    "check.open_storage_bucket.find.bucket_open.desc": {
        "en": "{url} allows unauthenticated listing of its contents.",
        "id": "{url} mengizinkan daftar isinya diakses tanpa autentikasi.",
    },
    "check.open_storage_bucket.find.bucket_open.rec": {
        "en": "Make the bucket private or restrict the bucket policy.",
        "id": "Jadikan bucket privat atau batasi bucket policy.",
    },
    "check.clickjacking.name": {"en": "Clickjacking Protection", "id": "Proteksi Clickjacking"},
    "check.clickjacking.description": {
        "en": "Checks framing protection: X-Frame-Options or CSP frame-ancestors.",
        "id": "Memeriksa perlindungan framing: X-Frame-Options atau directive frame-ancestors pada CSP.",
    },
    "check.clickjacking.find.no_protection.title": {
        "en": "No clickjacking protection",
        "id": "Tidak ada proteksi clickjacking",
    },
    "check.clickjacking.find.no_protection.desc": {
        "en": "Neither X-Frame-Options nor CSP frame-ancestors is present, so the page can be framed.",
        "id": "X-Frame-Options maupun CSP frame-ancestors tidak ada, sehingga halaman dapat di-frame.",
    },
    "check.clickjacking.find.no_protection.rec": {
        "en": "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
        "id": "Tambahkan X-Frame-Options: DENY atau CSP frame-ancestors 'none'.",
    },
    # ============================================================== CVE & auth
    "check.vulnerable_component.name": {"en": "Vulnerable Component (CVE)", "id": "Komponen Rentan (CVE)"},
    "check.vulnerable_component.description": {
        "en": "Matches detected component versions against a local CVE database.",
        "id": "Mencocokkan versi komponen yang terdeteksi dari header/HTML dengan basis data CVE lokal.",
    },
    "check.vulnerable_component.find.outdated.title": {
        "en": "Outdated {component} {version} (CVE {cve})",
        "id": "{component} {version} usang (CVE {cve})",
    },
    "check.vulnerable_component.find.outdated.desc": {
        "en": "{component} {version} is within a vulnerable range (safe: > {max}). {note}",
        "id": "{component} {version} berada pada rentang rentan (aman: > {max}). {note}",
    },
    "check.vulnerable_component.find.outdated.rec": {
        "en": "Upgrade {component} to at least {max} and review the changelog.",
        "id": "Perbarui {component} minimal ke {max} dan tinjau changelog.",
    },
    "check.basic_auth_hardening.name": {"en": "Basic Auth Hardening", "id": "Hardening Basic Auth"},
    "check.basic_auth_hardening.description": {
        "en": "Checks whether HTTP Basic Auth is used and whether login pages leak excessive detail.",
        "id": "Memeriksa apakah endpoint menggunakan HTTP Basic Auth dan apakah halaman login membuka informasi berlebihan.",
    },
    "check.basic_auth_hardening.find.basic_over_http.title": {
        "en": "Basic Auth over plain HTTP",
        "id": "Basic Auth melalui HTTP polos",
    },
    "check.basic_auth_hardening.find.basic_over_http.desc": {
        "en": "HTTP Basic Auth credentials are sent unencrypted over plain HTTP.",
        "id": "Kredensial HTTP Basic Auth dikirim tanpa enkripsi melalui HTTP polos.",
    },
    "check.basic_auth_hardening.find.basic_over_http.rec": {
        "en": "Enforce HTTPS before accepting Basic Auth credentials.",
        "id": "Wajibkan HTTPS sebelum menerima kredensial Basic Auth.",
    },
    "check.basic_auth_hardening.find.basic_auth.title": {
        "en": "HTTP Basic Auth in use",
        "id": "HTTP Basic Auth digunakan",
    },
    "check.basic_auth_hardening.find.basic_auth.desc": {
        "en": "The endpoint is protected with HTTP Basic Auth; credentials are base64-encoded (not encrypted).",
        "id": "Endpoint dilindungi HTTP Basic Auth; kredensial di-encode base64 (bukan dienkripsi).",
    },
    "check.basic_auth_hardening.find.basic_auth.rec": {
        "en": "Prefer session-based auth or ensure Basic Auth is behind HTTPS and rate limiting.",
        "id": "Utamakan autentikasi berbasis sesi atau pastikan Basic Auth di balik HTTPS dan rate limiting.",
    },
    "check.basic_auth_hardening.find.leaky_login.title": {
        "en": "Login page exposes debug details",
        "id": "Halaman login membocorkan detail debug",
    },
    "check.basic_auth_hardening.find.leaky_login.desc": {
        "en": "The login page contains debug/error hints: {hints}.",
        "id": "Halaman login mengandung petunjuk debug/error: {hints}.",
    },
    "check.basic_auth_hardening.find.leaky_login.rec": {
        "en": "Remove debug output and generic error pages from production.",
        "id": "Hapus output debug dan tampilkan halaman error generik di produksi.",
    },
    # ============================================================== ringkasan
    "check_summary.dns_skipped": {"en": "DNS check skipped ({error})", "id": "Pemeriksaan DNS dilewati ({error})"},
    "check_summary.caa_missing": {"en": "CAA record not found", "id": "Record CAA tidak ditemukan"},
    "check_summary.caa_present": {"en": "CAA record present ({count})", "id": "Record CAA tersedia ({count})"},
    "check_summary.dnssec_enabled": {"en": "DNSSEC enabled", "id": "DNSSEC aktif"},
    "check_summary.dnssec_missing": {"en": "DNSSEC not enabled", "id": "DNSSEC tidak aktif"},
    "check_summary.axfr_open": {
        "en": "Zone transfer allowed ({count} nameserver)",
        "id": "Transfer zona diizinkan ({count} name server)",
    },
    "check_summary.axfr_closed": {"en": "Zone transfer refused", "id": "Transfer zona ditolak"},
    "check_summary.takeover_found": {
        "en": "{count} dangling CNAME(s) found",
        "id": "{count} CNAME menggantung ditemukan",
    },
    "check_summary.takeover_none": {
        "en": "No dangling CNAME among {count} candidates",
        "id": "Tidak ada CNAME menggantung dari {count} kandidat",
    },
    "check_summary.jwt_issues": {"en": "{count} JWT issue(s) found", "id": "{count} masalah JWT ditemukan"},
    "check_summary.jwt_ok": {
        "en": "{count} JWT(s) followed best practice",
        "id": "{count} JWT mengikuti praktik terbaik",
    },
    "check_summary.no_tokens": {"en": "No JWT found on the page", "id": "Tidak ada JWT di halaman"},
    "check_summary.waf_present": {"en": "WAF detected: {names}", "id": "WAF terdeteksi: {names}"},
    "check_summary.no_waf": {"en": "No WAF signature detected", "id": "Tidak ada tanda WAF terdeteksi"},
    "check_summary.sitemap_found": {
        "en": "Sitemap found with {count} URL(s)",
        "id": "Sitemap ditemukan dengan {count} URL",
    },
    "check_summary.no_sitemap": {"en": "No sitemap.xml found", "id": "sitemap.xml tidak ditemukan"},
    "check_summary.cache_missing": {"en": "No Cache-Control header", "id": "Tidak ada header Cache-Control"},
    "check_summary.cache_public_sensitive": {
        "en": "Sensitive page is publicly cacheable",
        "id": "Halaman sensitif dapat di-cache publik",
    },
    "check_summary.cache_ok": {"en": "Cache policy is safe", "id": "Kebijakan cache aman"},
    "check_summary.host_reflected": {"en": "Host header reflected", "id": "Header Host dipantulkan"},
    "check_summary.host_safe": {"en": "Host header not reflected", "id": "Header Host tidak dipantulkan"},
    "check_summary.graphql_introspection": {"en": "GraphQL introspection enabled", "id": "Introspection GraphQL aktif"},
    "check_summary.graphql_disabled": {
        "en": "GraphQL endpoint present, introspection disabled",
        "id": "Endpoint GraphQL ada, introspection nonaktif",
    },
    "check_summary.graphql_absent": {"en": "No GraphQL endpoint found", "id": "Endpoint GraphQL tidak ditemukan"},
    "check_summary.bucket_open": {"en": "{count} open bucket(s) found", "id": "{count} bucket terbuka ditemukan"},
    "check_summary.bucket_closed": {
        "en": "Buckets referenced are not publicly listable",
        "id": "Bucket yang dirujuk tidak dapat didaftar publik",
    },
    "check_summary.no_buckets": {"en": "No storage bucket referenced", "id": "Tidak ada bucket penyimpanan dirujuk"},
    "check_summary.frame_ancestors": {"en": "CSP frame-ancestors present", "id": "CSP frame-ancestors tersedia"},
    "check_summary.xfo_present": {"en": "X-Frame-Options: {value}", "id": "X-Frame-Options: {value}"},
    "check_summary.clickjacking_unprotected": {
        "en": "No clickjacking protection",
        "id": "Tidak ada proteksi clickjacking",
    },
    "check_summary.cve_found": {"en": "{count} outdated component(s) found", "id": "{count} komponen usang ditemukan"},
    "check_summary.cve_none": {"en": "No outdated component detected", "id": "Tidak ada komponen usang terdeteksi"},
    "check_summary.basic_http": {"en": "Basic Auth over plain HTTP", "id": "Basic Auth melalui HTTP polos"},
    "check_summary.basic_present": {"en": "HTTP Basic Auth present", "id": "HTTP Basic Auth digunakan"},
    "check_summary.login_leaky": {
        "en": "Login page leaks debug details ({hints})",
        "id": "Halaman login membocorkan detail debug ({hints})",
    },
    "check_summary.no_basic_auth": {"en": "No Basic Auth exposure", "id": "Tidak ada paparan Basic Auth"},
    # ============================================================== injeksi mendalam
    "check.injection_xss_deep.name": {"en": "Deep Reflected XSS", "id": "XSS Reflected Mendalam"},
    "check.injection_xss_deep.description": {
        "en": "Context-aware XSS across every parameter found by the crawler, verifying unencoded reflection.",
        "id": "XSS kontekstual pada seluruh parameter yang ditemukan crawler dengan verifikasi pantulan yang tidak di-encode.",
    },
    "check.injection_xss_deep.find.reflected.title": {
        "en": "Reflected XSS at '{param}'",
        "id": "XSS reflected pada '{param}'",
    },
    "check.injection_xss_deep.find.reflected.desc": {
        "en": "An unencoded XSS payload in parameter '{param}' is reflected in the response.",
        "id": "Payload XSS tanpa encoding pada parameter '{param}' dipantulkan di respons.",
    },
    "check.injection_xss_deep.find.reflected.rec": {
        "en": "Apply context-aware output encoding and a strict CSP.",
        "id": "Terapkan encoding output sesuai konteks dan CSP ketat.",
    },
    "check.injection_sqli_deep.name": {"en": "Deep SQL Injection", "id": "SQL Injection Mendalam"},
    "check.injection_sqli_deep.description": {
        "en": "Error-based, boolean-based, and optional time-based SQL injection on crawled parameters.",
        "id": "SQLi error-based, boolean-based, dan time-based opsional pada parameter hasil crawler.",
    },
    "check.injection_sqli_deep.find.sqli.title": {
        "en": "SQL injection (error-based) at '{param}'",
        "id": "SQL injection (error-based) pada '{param}'",
    },
    "check.injection_sqli_deep.find.sqli.desc": {
        "en": "Payload '{payload}' on parameter '{param}' triggered SQL errors: {signals}",
        "id": "Payload '{payload}' pada parameter '{param}' memicu error SQL: {signals}",
    },
    "check.injection_sqli_deep.find.sqli.rec": {
        "en": "Use parameterised queries and hide SQL errors in production.",
        "id": "Gunakan queried terparameterisasi dan sembunyikan error SQL di produksi.",
    },
    "check.injection_sqli_deep.find.boolean.title": {
        "en": "SQL injection (boolean-based) at '{param}'",
        "id": "SQL injection (boolean-based) pada '{param}'",
    },
    "check.injection_sqli_deep.find.boolean.desc": {
        "en": "TRUE/FALSE conditions on parameter '{param}' produced different responses.",
        "id": "Kondisi TRUE/FALSE pada parameter '{param}' menghasilkan respons berbeda.",
    },
    "check.injection_sqli_deep.find.boolean.rec": {
        "en": "Use parameterised queries and consistent error handling.",
        "id": "Gunakan queried terparameterisasi dan penanganan error yang konsisten.",
    },
    "check.injection_sqli_deep.find.time.title": {
        "en": "SQL injection (time-based) at '{param}'",
        "id": "SQL injection (time-based) pada '{param}'",
    },
    "check.injection_sqli_deep.find.time.desc": {
        "en": "A time-delay payload on parameter '{param}' delayed the response by {delay}s.",
        "id": "Payload jeda waktu pada parameter '{param}' menunda respons {delay} detik.",
    },
    "check.injection_sqli_deep.find.time.rec": {
        "en": "Use parameterised queries; time-based confirmation needs manual review.",
        "id": "Gunakan queried terparameterisasi; konfirmasi time-based perlu peninjauan manual.",
    },
    "check.injection_ssti.name": {"en": "Server-Side Template Injection", "id": "Server-Side Template Injection"},
    "check.injection_ssti.description": {
        "en": "Tests template expression evaluation (SSTI) on reflected parameters.",
        "id": "Menguji evaluasi ekspresi template (SSTI) pada parameter yang terefleksi.",
    },
    "check.injection_ssti.find.ssti.title": {
        "en": "SSTI at '{param}' (payload {payload})",
        "id": "SSTI pada '{param}' (payload {payload})",
    },
    "check.injection_ssti.find.ssti.desc": {
        "en": "Template expression {payload} was evaluated by the server for parameter '{param}'.",
        "id": "Ekspresi template {payload} dievaluasi server untuk parameter '{param}'.",
    },
    "check.injection_ssti.find.ssti.rec": {
        "en": "Never render user input as templates; use safe templating with escaping.",
        "id": "Jangan pernah merender input pengguna sebagai template; gunakan template aman dengan escaping.",
    },
    "check.injection_command.name": {"en": "Command Injection", "id": "Command Injection"},
    "check.injection_command.description": {
        "en": "Tests non-destructive command injection (echo) on numeric parameters.",
        "id": "Menguji injeksi perintah non-destruktif (echo) pada parameter numerik.",
    },
    "check.injection_command.find.cmdi.title": {
        "en": "OS command injection at '{param}'",
        "id": "Injeksi perintah OS pada '{param}'",
    },
    "check.injection_command.find.cmdi.desc": {
        "en": "Command output was reflected for parameter '{param}', indicating OS command injection.",
        "id": "Output perintah terpantul untuk parameter '{param}', mengindikasikan injeksi perintah OS.",
    },
    "check.injection_command.find.cmdi.rec": {
        "en": "Avoid shell invocation with user input; use safe APIs and allowlists.",
        "id": "Hindari pemanggilan shell dengan input pengguna; gunakan API aman dan allowlist.",
    },
    "check.injection_lfi.name": {"en": "Path Traversal / LFI", "id": "Path Traversal / LFI"},
    "check.injection_lfi.description": {
        "en": "Tests path traversal to read local files (pattern-based, non-destructive).",
        "id": "Menguji traversal path untuk membaca file lokal (berbasis pola, non-destruktif).",
    },
    "check.injection_lfi.find.lfi.title": {
        "en": "Local file inclusion at '{param}'",
        "id": "Local file inclusion pada '{param}'",
    },
    "check.injection_lfi.find.lfi.desc": {
        "en": "Payload '{payload}' on parameter '{param}' returned the content of a local file.",
        "id": "Payload '{payload}' pada parameter '{param}' mengembalikan isi file lokal.",
    },
    "check.injection_lfi.find.lfi.rec": {
        "en": "Use an allowlist of permitted files and canonicalise paths.",
        "id": "Gunakan allowlist file yang diizinkan dan kanonikalisasi path.",
    },
    "check.injection_crlf.name": {"en": "CRLF / Header Injection", "id": "CRLF / Header Injection"},
    "check.injection_crlf.description": {
        "en": "Tests header injection via parameters (HTTP response splitting).",
        "id": "Menguji injeksi header via parameter (response splitting).",
    },
    "check.injection_crlf.find.crlf.title": {"en": "CRLF injection at '{param}'", "id": "Injeksi CRLF pada '{param}'"},
    "check.injection_crlf.find.crlf.desc": {
        "en": "CRLF payload on parameter '{param}' injected a header into the response.",
        "id": "Payload CRLF pada parameter '{param}' menyisipkan header ke respons.",
    },
    "check.injection_crlf.find.crlf.rec": {
        "en": "Reject CR/LF in input and set headers with safe APIs.",
        "id": "Tolak CR/LF pada input dan atur header dengan API aman.",
    },
    # ringkasan
    "check_summary.ssti_found": {"en": "{count} SSTI indication(s) found", "id": "{count} indikasi SSTI ditemukan"},
    "check_summary.ssti_none": {
        "en": "{count} parameter(s) tested, no SSTI",
        "id": "{count} parameter diuji, tidak ada SSTI",
    },
    "check_summary.cmdi_found": {
        "en": "{count} command injection indication(s)",
        "id": "{count} indikasi command injection",
    },
    "check_summary.cmdi_none": {
        "en": "{count} parameter(s) tested, no command injection",
        "id": "{count} parameter diuji, tidak ada command injection",
    },
    "check_summary.lfi_found": {"en": "{count} LFI indication(s) found", "id": "{count} indikasi LFI ditemukan"},
    "check_summary.lfi_none": {
        "en": "{count} parameter(s) tested, no LFI",
        "id": "{count} parameter diuji, tidak ada LFI",
    },
    "check_summary.crlf_found": {"en": "{count} CRLF injection indication(s)", "id": "{count} indikasi injeksi CRLF"},
    "check_summary.crlf_none": {
        "en": "{count} parameter(s) tested, no CRLF injection",
        "id": "{count} parameter diuji, tidak ada injeksi CRLF",
    },
}
