"""Katalog terjemahan untuk 21 modul pemeriksaan (nama, ringkasan, temuan).

Kunci mengikuti pola ``check.<check_id>.<aspek>``. Nama modul memakai
``check.<id>.name`` / ``.description``; temuan memakai ``.find.<varian>``
dengan varian ``title``, ``desc``, dan ``rec``.
"""

from __future__ import annotations

CHECKS_CATALOG: dict[str, dict[str, str]] = {
    # ============================================================== recon
    "check.http_reachability.name": {
        "en": "HTTP Connectivity & Response",
        "id": "Konektivitas & Respons HTTP",
    },
    "check.http_reachability.description": {
        "en": "Verifies the target is reachable and records status, response time, and page title.",
        "id": "Memastikan target dapat diakses dan mencatat status, waktu respons, serta judul halaman.",
    },
    "check.http_reachability.find.unreachable.title": {
        "en": "Target is unreachable",
        "id": "Target tidak dapat diakses",
    },
    "check.http_reachability.find.server_error.title": {
        "en": "Server returned a 5xx error",
        "id": "Server mengembalikan error 5xx",
    },
    "check.http_reachability.find.server_error.desc": {
        "en": "The target replied with HTTP {status} for its home page.",
        "id": "Target membalas HTTP {status} untuk halaman utama.",
    },
    "check.http_reachability.find.server_error.rec": {
        "en": "Check the server logs and make sure the home page is publicly reachable.",
        "id": "Periksa log server dan pastikan halaman utama dapat diakses publik.",
    },
    "check.http_reachability.find.client_error.title": {
        "en": "Home page returned an error",
        "id": "Halaman utama mengembalikan error",
    },
    "check.http_reachability.find.client_error.desc": {
        "en": "The target replied with HTTP {status} for its home page.",
        "id": "Target membalas HTTP {status} untuk halaman utama.",
    },
    "check.http_reachability.find.client_error.rec": {
        "en": "Verify that the target URL is correct or that the page is intentionally restricted.",
        "id": "Verifikasi apakah URL target sudah benar atau halaman memang dibatasi.",
    },

    "check.https_enforcement.name": {"en": "HTTPS Enforcement", "id": "Pemaksaan HTTPS"},
    "check.https_enforcement.description": {
        "en": "Checks whether HTTP redirects to HTTPS and does not serve unencrypted content.",
        "id": "Memeriksa apakah versi HTTP mengarahkan ke HTTPS dan tidak menyajikan konten tanpa enkripsi.",
    },
    "check.https_enforcement.find.plain_http.title": {
        "en": "Target is served over HTTP",
        "id": "Target diakses lewat HTTP",
    },
    "check.https_enforcement.find.plain_http.desc": {
        "en": "The home page is served without TLS so data can be intercepted or altered.",
        "id": "Halaman utama dilayani tanpa TLS sehingga data dapat disadap atau diubah.",
    },
    "check.https_enforcement.find.plain_http.rec": {
        "en": "Enable HTTPS and redirect all HTTP traffic to HTTPS.",
        "id": "Aktifkan HTTPS dan alihkan seluruh lalu lintas HTTP ke HTTPS.",
    },
    "check.https_enforcement.find.no_redirect.title": {
        "en": "Content available over HTTP without redirect",
        "id": "Konten tersedia lewat HTTP tanpa redirect",
    },
    "check.https_enforcement.find.no_redirect.desc": {
        "en": "The page can be reached over HTTP and is not redirected to HTTPS.",
        "id": "Halaman dapat diakses melalui HTTP dan tidak dialihkan ke HTTPS.",
    },
    "check.https_enforcement.find.no_redirect.rec": {
        "en": "Add a permanent 301 redirect from HTTP to HTTPS.",
        "id": "Tambahkan redirect 301 permanen dari HTTP ke HTTPS.",
    },

    "check.tech_fingerprint.name": {"en": "Technology Fingerprint", "id": "Fingerprint Teknologi"},
    "check.tech_fingerprint.description": {
        "en": "Identifies servers, frameworks, and libraries detected from headers and HTML.",
        "id": "Mengidentifikasi server, kerangka kerja, dan pustaka yang terdeteksi dari header dan HTML.",
    },

    "check.robots_security_txt.name": {"en": "robots.txt & security.txt", "id": "robots.txt & security.txt"},
    "check.robots_security_txt.description": {
        "en": "Fetches robots.txt and security.txt and flags sensitive paths exposed in robots.txt.",
        "id": "Mengambil robots.txt dan security.txt, serta menandai path sensitif yang terbuka di robots.txt.",
    },
    "check.robots_security_txt.find.sensitive_paths.title": {
        "en": "robots.txt exposes sensitive paths",
        "id": "robots.txt mengungkap path sensitif",
    },
    "check.robots_security_txt.find.sensitive_paths.desc": {
        "en": "robots.txt lists administrative or sensitive paths that help attackers map the application.",
        "id": "robots.txt memuat path administratif/sensitif yang membantu penyerang memetakan aplikasi.",
    },
    "check.robots_security_txt.find.sensitive_paths.rec": {
        "en": "Do not rely on robots.txt to hide sensitive areas; use access controls instead.",
        "id": "Jangan mengandalkan robots.txt untuk menyembunyikan area sensitif; gunakan kontrol akses.",
    },
    "check.robots_security_txt.find.no_security_txt.title": {
        "en": "security.txt is missing",
        "id": "security.txt belum tersedia",
    },
    "check.robots_security_txt.find.no_security_txt.desc": {
        "en": "No security.txt file was found for vulnerability reporting.",
        "id": "Tidak ditemukan file security.txt untuk kanal pelaporan kerentanan.",
    },
    "check.robots_security_txt.find.no_security_txt.rec": {
        "en": "Add /.well-known/security.txt according to RFC 9116.",
        "id": "Tambahkan /.well-known/security.txt sesuai RFC 9116.",
    },

    # ============================================================== headers
    "check.security_headers.name": {"en": "HTTP Security Headers", "id": "Header Keamanan HTTP"},
    "check.security_headers.description": {
        "en": "Checks key security headers: HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy.",
        "id": "Memeriksa header keamanan penting: HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy.",
    },
    "check.security_headers.find.missing.title": {
        "en": "{header} header is missing",
        "id": "Header {header} tidak ada",
    },
    "check.security_headers.find.missing.desc": {
        "en": "The response from {url} does not include the {header} header. {why}",
        "id": "Respons {url} tidak memuat header {header}. {why}",
    },

    "check.cookie_security.name": {"en": "Cookie Security Attributes", "id": "Atribut Keamanan Cookie"},
    "check.cookie_security.description": {
        "en": "Checks the Secure, HttpOnly, and SameSite attributes of cookies set by the server.",
        "id": "Memeriksa atribut Secure, HttpOnly, dan SameSite pada cookie yang diset server.",
    },
    "check.cookie_security.find.no_secure.title": {
        "en": "Cookie '{name}' lacks the Secure attribute",
        "id": "Cookie '{name}' tanpa atribut Secure",
    },
    "check.cookie_security.find.no_secure.desc": {
        "en": "The cookie is sent over HTTPS without the Secure attribute.",
        "id": "Cookie dikirim melalui koneksi HTTPS tanpa atribut Secure.",
    },
    "check.cookie_security.find.no_secure.rec": {
        "en": "Add the Secure attribute to the cookie.",
        "id": "Tambahkan atribut Secure pada cookie.",
    },
    "check.cookie_security.find.no_httponly.title": {
        "en": "Cookie '{name}' lacks the HttpOnly attribute",
        "id": "Cookie '{name}' tanpa atribut HttpOnly",
    },
    "check.cookie_security.find.no_httponly.desc": {
        "en": "The cookie can be read by JavaScript, so it can be stolen via XSS.",
        "id": "Cookie dapat dibaca JavaScript, sehingga rentan dicuri lewat XSS.",
    },
    "check.cookie_security.find.no_httponly.rec": {
        "en": "Add the HttpOnly attribute to cookies that JavaScript does not need.",
        "id": "Tambahkan atribut HttpOnly pada cookie yang tidak perlu diakses JavaScript.",
    },
    "check.cookie_security.find.no_samesite.title": {
        "en": "Cookie '{name}' lacks the SameSite attribute",
        "id": "Cookie '{name}' tanpa atribut SameSite",
    },
    "check.cookie_security.find.no_samesite.desc": {
        "en": "Without SameSite, the cookie may be sent on cross-site requests.",
        "id": "Tanpa SameSite, cookie berisiko dikirim pada permintaan lintas situs.",
    },
    "check.cookie_security.find.no_samesite.rec": {
        "en": "Set SameSite=Lax or Strict.",
        "id": "Atur SameSite=Lax atau Strict.",
    },

    "check.cors_policy.name": {"en": "CORS Policy", "id": "Kebijakan CORS"},
    "check.cors_policy.description": {
        "en": "Tests whether the server reflects arbitrary Origins or allows cross-origin credentials.",
        "id": "Menguji apakah server memantulkan Origin sembarang atau mengizinkan kredensial lintas origin.",
    },
    "check.cors_policy.find.wildcard_creds.title": {
        "en": "CORS allows any origin with credentials",
        "id": "CORS mengizinkan origin apa pun dengan kredensial",
    },
    "check.cors_policy.find.wildcard_creds.desc": {
        "en": "The server returns Access-Control-Allow-Origin: * together with credentials.",
        "id": "Server mengembalikan Access-Control-Allow-Origin: * bersamaan dengan kredensial.",
    },
    "check.cors_policy.find.wildcard_creds.rec": {
        "en": "Restrict allowed origins and never combine a wildcard with credentials.",
        "id": "Batasi origin yang diizinkan dan jangan kombinasikan wildcard dengan kredensial.",
    },
    "check.cors_policy.find.wildcard.title": {
        "en": "CORS allows any origin",
        "id": "CORS mengizinkan origin apa pun",
    },
    "check.cors_policy.find.wildcard.desc": {
        "en": "Access-Control-Allow-Origin: * lets any site read the response (without credentials).",
        "id": "Access-Control-Allow-Origin: * mengizinkan situs mana pun membaca respons (tanpa kredensial).",
    },
    "check.cors_policy.find.wildcard.rec": {
        "en": "If the API is not public, restrict Access-Control-Allow-Origin to trusted origins.",
        "id": "Jika API tidak publik, batasi Access-Control-Allow-Origin ke origin tepercaya.",
    },
    "check.cors_policy.find.reflect_creds.title": {
        "en": "CORS reflects arbitrary Origin with credentials",
        "id": "CORS memantulkan Origin sembarang dengan kredensial",
    },
    "check.cors_policy.find.reflect_creds.desc": {
        "en": "The server reflects the request Origin and allows credentials.",
        "id": "Server memantulkan Origin dari permintaan dan mengizinkan kredensial.",
    },
    "check.cors_policy.find.reflect_creds.rec": {
        "en": "Use an explicit origin allowlist; never reflect the Origin header.",
        "id": "Gunakan allowlist origin eksplisit, jangan pantulkan header Origin.",
    },
    "check.cors_policy.find.reflect.title": {
        "en": "CORS reflects arbitrary Origin",
        "id": "CORS memantulkan Origin sembarang",
    },
    "check.cors_policy.find.reflect.desc": {
        "en": "The server reflects the Origin value from the scanner request.",
        "id": "Server memantulkan nilai Origin dari permintaan pemindai.",
    },
    "check.cors_policy.find.reflect.rec": {
        "en": "Use an explicit origin allowlist.",
        "id": "Gunakan allowlist origin eksplisit.",
    },

    "check.http_methods.name": {"en": "HTTP Methods & Options", "id": "Metode HTTP & Opsi"},
    "check.http_methods.description": {
        "en": "Inspects HTTP methods offered by OPTIONS and flags risky enabled methods.",
        "id": "Memeriksa metode HTTP yang ditawarkan OPTIONS dan menandai metode berisiko yang aktif.",
    },
    "check.http_methods.find.trace.title": {"en": "TRACE method is enabled", "id": "Metode TRACE aktif"},
    "check.http_methods.find.trace.desc": {
        "en": "The server appears to allow the TRACE method, usable for cross-site tracing.",
        "id": "Server tampak mengizinkan metode TRACE yang dapat dipakai untuk cross-site tracing.",
    },
    "check.http_methods.find.trace.rec": {
        "en": "Disable the TRACE method on the server.",
        "id": "Nonaktifkan metode TRACE pada server.",
    },
    "check.http_methods.find.risky.title": {
        "en": "Risky methods offered on the root",
        "id": "Metode berisiko ditawarkan pada root",
    },
    "check.http_methods.find.risky.desc": {
        "en": "The server advertises PUT/DELETE methods on the home page.",
        "id": "Server mengumumkan metode PUT/DELETE pada halaman utama.",
    },
    "check.http_methods.find.risky.rec": {
        "en": "Restrict risky methods to endpoints that require authentication.",
        "id": "Batasi metode berisiko hanya pada endpoint yang memerlukan autentikasi.",
    },

    "check.mixed_content.name": {"en": "Mixed Content", "id": "Konten Campuran (Mixed Content)"},
    "check.mixed_content.description": {
        "en": "Detects HTTP resources loaded by an HTTPS page.",
        "id": "Memeriksa aset HTTP yang dimuat halaman HTTPS.",
    },
    "check.mixed_content.find.mixed.title": {
        "en": "Mixed HTTP content on an HTTPS page",
        "id": "Konten campuran HTTP pada halaman HTTPS",
    },
    "check.mixed_content.find.mixed.desc": {
        "en": "Found {count} resource(s) loaded over HTTP on an HTTPS page.",
        "id": "Ditemukan {count} aset yang dimuat lewat HTTP pada halaman HTTPS.",
    },
    "check.mixed_content.find.mixed.rec": {
        "en": "Switch all resource URLs to HTTPS.",
        "id": "Ganti seluruh URL aset ke HTTPS.",
    },

    # ============================================================== exposure
    "check.sensitive_files.name": {"en": "Exposed Sensitive Files", "id": "File Sensitif Terbuka"},
    "check.sensitive_files.description": {
        "en": "Looks for exposed configuration files, backups, and repository metadata.",
        "id": "Memeriksa keberadaan file konfigurasi, backup, dan metadata repositori yang umum terpapar.",
    },
    "check.sensitive_files.find.exposed.title": {
        "en": "Sensitive file found: {path}",
        "id": "File sensitif ditemukan: {path}",
    },
    "check.sensitive_files.find.exposed.desc": {
        "en": "{path} is publicly accessible without authentication and was detected as {label}.",
        "id": "{path} dapat diakses publik tanpa autentikasi dan terdeteksi sebagai {label}.",
    },
    "check.sensitive_files.find.exposed.rec": {
        "en": "Remove the file from the web root or block access at the server configuration.",
        "id": "Hapus file dari root web atau blokir akses lewat konfigurasi server.",
    },

    "check.directory_listing.name": {"en": "Directory Listing", "id": "Directory Listing"},
    "check.directory_listing.description": {
        "en": "Detects common directories that show an index (autoindex) or an admin login page.",
        "id": "Mendeteksi direktori umum yang menampilkan daftar isi (autoindex) atau halaman login panel.",
    },
    "check.directory_listing.find.listing.title": {
        "en": "Directory listing enabled: {path}",
        "id": "Directory listing aktif: {path}",
    },
    "check.directory_listing.find.listing.desc": {
        "en": "Directory {path} lists its contents.",
        "id": "Direktori {path} menampilkan daftar isi.",
    },
    "check.directory_listing.find.listing.rec": {
        "en": "Disable autoindex (Apache: Options -Indexes; Nginx: autoindex off).",
        "id": "Nonaktifkan autoindex (Apache: Options -Indexes; Nginx: autoindex off).",
    },
    "check.directory_listing.find.admin_panel.title": {
        "en": "Administrative panel detected",
        "id": "Panel administratif terdeteksi",
    },
    "check.directory_listing.find.admin_panel.desc": {
        "en": "Several administrative paths returned an active page.",
        "id": "Beberapa path administratif mengembalikan halaman aktif.",
    },
    "check.directory_listing.find.admin_panel.rec": {
        "en": "Make sure admin panels are protected by strong authentication, MFA, and IP restrictions.",
        "id": "Pastikan panel admin dilindungi autentikasi kuat, MFA, dan pembatasan IP.",
    },

    "check.sensitive_error_pages.name": {
        "en": "Error Pages & Stack Traces",
        "id": "Error Page & Stack Trace",
    },
    "check.sensitive_error_pages.description": {
        "en": "Triggers a random path to see whether the server leaks stack traces or internals.",
        "id": "Memicu path acak untuk melihat apakah server membocorkan stack trace atau detail internal.",
    },
    "check.sensitive_error_pages.find.leak.title": {
        "en": "Error page leaks internal details",
        "id": "Halaman error membocorkan detail internal",
    },
    "check.sensitive_error_pages.find.leak.desc": {
        "en": "The error response contains debugging messages/stack traces: {leaks}",
        "id": "Respons error memuat pesan debugging/stack trace: {leaks}",
    },
    "check.sensitive_error_pages.find.leak.rec": {
        "en": "Disable debug mode and show generic error pages in production.",
        "id": "Matikan mode debug dan tampilkan halaman error generik di produksi.",
    },

    # ============================================================== web
    "check.xss_reflected.name": {"en": "Reflected XSS Test", "id": "Uji XSS Reflected"},
    "check.xss_reflected.description": {
        "en": "Injects non-destructive XSS payloads into discovered parameters and checks for unencoded reflection.",
        "id": "Menyisipkan payload XSS non-destruktif pada parameter yang ditemukan dan memeriksa pantulan tanpa encoding.",
    },
    "check.xss_reflected.find.reflected.title": {"en": "Potential reflected XSS", "id": "Potensi XSS reflected"},
    "check.xss_reflected.find.reflected.desc": {
        "en": "An XSS payload in parameter '{param}' is reflected without encoding in the response.",
        "id": "Payload XSS pada parameter '{param}' dipantulkan tanpa encoding pada respons.",
    },
    "check.xss_reflected.find.reflected.rec": {
        "en": "Apply context-aware output encoding and a strict CSP.",
        "id": "Lakukan encoding/escaping output sesuai konteks dan terapkan CSP ketat.",
    },
    "check.xss_reflected.find.partial.title": {
        "en": "Potential reflected XSS (partial)",
        "id": "Potensi XSS reflected (parsial)",
    },
    "check.xss_reflected.find.partial.desc": {
        "en": "Parameter '{param}' reflects a script tag without full sanitisation.",
        "id": "Parameter '{param}' memantulkan tag script tanpa sanitasi penuh.",
    },
    "check.xss_reflected.find.partial.rec": {
        "en": "Encode output and use a Content-Security-Policy.",
        "id": "Encode output dan gunakan Content-Security-Policy.",
    },

    "check.sqli_error_based.name": {
        "en": "SQL Injection Test (Error-based)",
        "id": "Uji SQL Injection (Error-based)",
    },
    "check.sqli_error_based.description": {
        "en": "Sends quote payloads to GET parameters and looks for SQL errors in the response.",
        "id": "Mengirim payload kutip pada parameter GET dan memeriksa error SQL pada respons.",
    },
    "check.sqli_error_based.find.sqli.title": {
        "en": "Possible SQL Injection (error-based)",
        "id": "Indikasi SQL Injection (error-based)",
    },
    "check.sqli_error_based.find.sqli.desc": {
        "en": "Payload '{payload}' on parameter '{param}' triggered SQL error messages: {signals}",
        "id": "Payload '{payload}' pada parameter '{param}' memicu pesan error SQL: {signals}",
    },
    "check.sqli_error_based.find.sqli.rec": {
        "en": "Use parameterised queries/prepared statements and disable SQL error messages in production.",
        "id": "Gunakan parameterized query/prepared statement dan matikan pesan error SQL di produksi.",
    },

    "check.open_redirect.name": {"en": "Open Redirect", "id": "Open Redirect"},
    "check.open_redirect.description": {
        "en": "Tests common redirect parameters and checks whether the server redirects to an external domain.",
        "id": "Menguji parameter URL yang umum dipakai untuk redirect dan memeriksa apakah server mengalihkan ke domain luar.",
    },
    "check.open_redirect.find.redirect.title": {"en": "Open redirect detected", "id": "Open redirect terdeteksi"},
    "check.open_redirect.find.redirect.desc": {
        "en": "Parameter '{param}' redirects users to an external domain without validation.",
        "id": "Parameter '{param}' mengalihkan pengguna ke domain eksternal tanpa validasi.",
    },
    "check.open_redirect.find.redirect.rec": {
        "en": "Validate redirect targets against an allowlist or use relative paths.",
        "id": "Validasi tujuan redirect terhadap allowlist atau gunakan relatif path.",
    },

    "check.csrf_protection.name": {"en": "CSRF Protection on Forms", "id": "Proteksi CSRF pada Form"},
    "check.csrf_protection.description": {
        "en": "Checks whether state-changing forms include an anti-CSRF token.",
        "id": "Memeriksa apakah form yang mengubah state memiliki token anti-CSRF.",
    },
    "check.csrf_protection.find.weak.title": {
        "en": "POST form without an anti-CSRF token",
        "id": "Form POST tanpa token anti-CSRF",
    },
    "check.csrf_protection.find.weak.desc": {
        "en": "Found {count} POST form(s) without a detected CSRF token.",
        "id": "Ditemukan {count} form POST yang tidak memuat token CSRF yang terdeteksi.",
    },
    "check.csrf_protection.find.weak.rec": {
        "en": "Add a server-validated CSRF token and set the cookie SameSite attribute.",
        "id": "Tambahkan token CSRF yang divalidasi server dan atur cookie SameSite.",
    },

    # ============================================================== infra
    "check.tls_certificate.name": {"en": "TLS Certificate", "id": "Sertifikat TLS"},
    "check.tls_certificate.description": {
        "en": "Checks validity period, issuer, and hostname match of the target HTTPS certificate.",
        "id": "Memeriksa masa berlaku, penerbit, dan kecocokan hostname sertifikat TLS target HTTPS.",
    },
    "check.tls_certificate.find.unreachable.title": {"en": "TLS is unreachable", "id": "TLS tidak dapat dihubungi"},
    "check.tls_certificate.find.unreachable.desc": {
        "en": "The TLS connection to {host}:{port} failed: {error}",
        "id": "Koneksi TLS ke {host}:{port} gagal: {error}",
    },
    "check.tls_certificate.find.unreachable.rec": {
        "en": "Make sure the certificate and HTTPS service work correctly.",
        "id": "Pastikan sertifikat dan layanan HTTPS berfungsi benar.",
    },
    "check.tls_certificate.find.expired.title": {"en": "TLS certificate expired", "id": "Sertifikat TLS kedaluwarsa"},
    "check.tls_certificate.find.expired.desc": {
        "en": "The TLS certificate expired {days} days ago.",
        "id": "Sertifikat TLS telah kedaluwarsa {days} hari yang lalu.",
    },
    "check.tls_certificate.find.expired.rec": {
        "en": "Renew the TLS certificate immediately.",
        "id": "Segera perbarui sertifikat TLS.",
    },
    "check.tls_certificate.find.expiring.title": {
        "en": "TLS certificate expiring soon",
        "id": "Sertifikat TLS hampir kedaluwarsa",
    },
    "check.tls_certificate.find.expiring.desc": {
        "en": "The TLS certificate expires in {days} days.",
        "id": "Sertifikat TLS akan kedaluwarsa dalam {days} hari.",
    },
    "check.tls_certificate.find.expiring.rec": {
        "en": "Schedule certificate renewal before expiry.",
        "id": "Jadwalkan pembaruan sertifikat sebelum kedaluwarsa.",
    },
    "check.tls_certificate.find.hostname.title": {
        "en": "Hostname does not match the certificate (SAN)",
        "id": "Hostname tidak cocok dengan sertifikat (SAN)",
    },
    "check.tls_certificate.find.hostname.desc": {
        "en": "Host {host} is not listed in the certificate SAN ({sans}).",
        "id": "Host {host} tidak tercantum dalam SAN sertifikat ({sans}).",
    },
    "check.tls_certificate.find.hostname.rec": {
        "en": "Issue a certificate that covers the target hostname.",
        "id": "Terbitkan sertifikat yang mencakup hostname target.",
    },

    "check.dns_records.name": {"en": "DNS Records", "id": "Pemeriksaan DNS"},
    "check.dns_records.description": {
        "en": "Fetches A/AAAA, NS, and MX records to map the domain infrastructure.",
        "id": "Mengambil record A/AAAA, NS, dan MX untuk memetakan infrastruktur domain.",
    },
    "check.dns_records.find.no_records.title": {
        "en": "Domain has no A/AAAA record",
        "id": "Domain tidak memiliki record A/AAAA",
    },
    "check.dns_records.find.no_records.desc": {
        "en": "DNS resolution for {host} produced no IP address.",
        "id": "Resolusi DNS untuk {host} tidak menghasilkan alamat IP.",
    },
    "check.dns_records.find.no_records.rec": {
        "en": "Check the domain DNS configuration.",
        "id": "Periksa konfigurasi DNS domain.",
    },
    "check.dns_records.find.no_spf.title": {"en": "SPF record not found", "id": "Record SPF tidak ditemukan"},
    "check.dns_records.find.no_spf.desc": {
        "en": "No SPF TXT record was found for the domain, weakening email spoofing protection.",
        "id": "Tidak ditemukan record TXT SPF pada domain, sehingga perlindungan spoofing email berkurang.",
    },
    "check.dns_records.find.no_spf.rec": {
        "en": "Add an SPF TXT record that restricts legitimate senders.",
        "id": "Tambahkan record TXT SPF yang membatasi pengirim email sah.",
    },

    "check.email_dmarc.name": {"en": "DMARC", "id": "DMARC"},
    "check.email_dmarc.description": {
        "en": "Checks for a DMARC record at _dmarc.<domain>.",
        "id": "Memeriksa keberadaan record DMARC pada _dmarc.domain.",
    },
    "check.email_dmarc.find.missing.title": {"en": "DMARC is not configured", "id": "DMARC tidak dikonfigurasi"},
    "check.email_dmarc.find.missing.desc": {
        "en": "No DMARC record was found, making the domain more prone to email abuse.",
        "id": "Tidak ditemukan record DMARC, sehingga domain lebih rentan untuk penyalahgunaan email.",
    },
    "check.email_dmarc.find.missing.rec": {
        "en": "Add a TXT record at _dmarc with a p=quarantine or p=reject policy.",
        "id": "Tambahkan TXT record _dmarc dengan kebijakan p=quarantine atau p=reject.",
    },

    # ============================================================== network
    "check.open_ports.name": {"en": "Open Port Scan", "id": "Pemindaian Port Terbuka"},
    "check.open_ports.description": {
        "en": "Attempts TCP connections to common configured ports and reports those that are open.",
        "id": "Mencoba koneksi TCP ke daftar port umum yang dikonfigurasi dan melaporkan port yang terbuka.",
    },
    "check.open_ports.find.open.title": {
        "en": "Port {port} ({service}) is publicly open",
        "id": "Port {port} ({service}) terbuka ke publik",
    },
    "check.open_ports.find.open.desc": {
        "en": "TCP port {port} accepts external connections. Exposed service: {service}.",
        "id": "Port TCP {port} menerima koneksi dari luar. Layanan yang terpapar: {service}.",
    },
    "check.open_ports.find.open.rec": {
        "en": "Restrict access to port {port} via firewall/security group, or close it if unnecessary.",
        "id": "Batasi akses port {port} lewat firewall/security group atau tutup bila tidak diperlukan.",
    },

    "check.subdomain_enum.name": {"en": "Subdomain Enumeration (DNS)", "id": "Enumerasi Subdomain (DNS)"},
    "check.subdomain_enum.description": {
        "en": "Resolves common subdomains via public DNS to find extra attack surface.",
        "id": "Mencoba daftar subdomain umum via DNS publik untuk menemukan permukaan serangan tambahan.",
    },
    "check.subdomain_enum.find.found.title": {"en": "Subdomains detected", "id": "Subdomain terdeteksi"},
    "check.subdomain_enum.find.found.desc": {
        "en": "Found {count} active subdomain(s) for {domain}.",
        "id": "Ditemukan {count} subdomain aktif untuk domain {domain}.",
    },
    "check.subdomain_enum.find.found.rec": {
        "en": "Make sure every subdomain is inventoried and follows the same security baseline.",
        "id": "Pastikan seluruh subdomain terinventarisasi dan mengikuti standar keamanan yang sama.",
    },

    # ---------------------------------------------------------------- ringkasan
    "check_summary.fetch_failed": {
        "en": "Request failed: {error}",
        "id": "Permintaan gagal: {error}",
    },
    "check_summary.http_error": {"en": "HTTP {status} — server error", "id": "HTTP {status} — server error"},
    "check_summary.http_status": {"en": "HTTP {status}", "id": "HTTP {status}"},
    "check_summary.https_missing": {
        "en": "Target uses HTTP without encryption",
        "id": "Target memakai HTTP tanpa enkripsi",
    },
    "check_summary.unreachable": {"en": "Connection failed: {error}", "id": "Gagal terhubung: {error}"},
    "check_summary.http_ok": {"en": "HTTP {status} in {ms} ms", "id": "HTTP {status} dalam {ms} ms"},
    "check_summary.https_not_served": {
        "en": "HTTP does not serve content (good)",
        "id": "HTTP tidak melayani konten (baik)",
    },
    "check_summary.https_redirect": {"en": "HTTP redirects to HTTPS", "id": "HTTP dialihkan ke HTTPS"},
    "check_summary.http_rejects": {"en": "HTTP rejects ({status})", "id": "HTTP menolak ({status})"},
    "check_summary.http_serves": {
        "en": "HTTP serves content without redirect",
        "id": "HTTP melayani konten tanpa redirect",
    },
    "check_summary.detected": {"en": "Detected: {label}", "id": "Terdeteksi: {label}"},
    "check_summary.no_fingerprint": {
        "en": "No fingerprint detected",
        "id": "Fingerprint tidak terdeteksi",
    },
    "check_summary.robots_checked": {"en": "robots.txt checked", "id": "robots.txt diperiksa"},
    "check_summary.robots_checked_security_txt": {
        "en": "robots.txt checked, security.txt present",
        "id": "robots.txt diperiksa, security.txt ada",
    },
    "check_summary.headers_all": {
        "en": "All key security headers present",
        "id": "Semua header keamanan utama tersedia",
    },
    "check_summary.headers_missing": {"en": "Missing: {names}", "id": "Tidak ada: {names}"},
    "check_summary.no_cookies": {"en": "No cookies were set", "id": "Tidak ada cookie yang diset"},
    "check_summary.cookies_safe": {"en": "All cookies are safe", "id": "Semua cookie aman"},
    "check_summary.cookies_issues": {
        "en": "{count} cookie attribute issue(s)",
        "id": "{count} masalah atribut cookie",
    },
    "check_summary.cors_wildcard_creds": {
        "en": "CORS wildcard + credentials",
        "id": "CORS wildcard + credentials",
    },
    "check_summary.cors_wildcard": {"en": "CORS wildcard open", "id": "CORS wildcard terbuka"},
    "check_summary.cors_reflect_creds": {
        "en": "CORS reflects origin + credentials",
        "id": "CORS memantulkan origin + kredensial",
    },
    "check_summary.cors_reflect": {"en": "CORS reflects Origin", "id": "CORS memantulkan Origin"},
    "check_summary.cors_origin_only": {"en": "Origin allowed: {origin}", "id": "Origin hanya untuk: {origin}"},
    "check_summary.cors_none": {"en": "No open CORS header", "id": "Tidak ada header CORS terbuka"},
    "check_summary.methods_not_disclosed": {
        "en": "Server does not disclose allowed methods",
        "id": "Server tidak mengungkap daftar metode",
    },
    "check_summary.methods_risky": {"en": "Detected methods: {methods}", "id": "Metode terdeteksi: {methods}"},
    "check_summary.mixed_none": {"en": "No mixed content", "id": "Tidak ada konten campuran"},
    "check_summary.mixed_found": {
        "en": "{count} HTTP resource(s) on an HTTPS page",
        "id": "{count} aset HTTP di halaman HTTPS",
    },
    "check_summary.no_files": {
        "en": "No sensitive files among the {count} tested paths",
        "id": "Tidak ada file sensitif dari {count} path yang diuji",
    },
    "check_summary.files_found": {"en": "{count} sensitive file(s) exposed", "id": "{count} file sensitif terbuka"},
    "check_summary.listings_found": {
        "en": "{count} directory listing(s) found",
        "id": "{count} directory listing ditemukan",
    },
    "check_summary.no_listings": {"en": "No directory listing found", "id": "Tidak ada directory listing ditemukan"},
    "check_summary.admin_paths": {"en": "{count} active admin path(s)", "id": "{count} panel/admin path aktif"},
    "check_summary.generic_error": {
        "en": "Generic error page (HTTP {status})",
        "id": "Halaman error generik (HTTP {status})",
    },
    "check_summary.error_leaks": {"en": "Leaks: {leaks}", "id": "Bocoran: {leaks}"},
    "check_summary.xss_found": {"en": "{count} XSS reflected indication(s)", "id": "{count} indikasi XSS reflected"},
    "check_summary.xss_none": {
        "en": "{count} XSS tests did not reflect the payload",
        "id": "{count} uji XSS tidak memantulkan payload",
    },
    "check_summary.sqli_found": {
        "en": "{count} SQL injection indication(s)",
        "id": "{count} indikasi SQL injection",
    },
    "check_summary.sqli_none": {
        "en": "{count} SQLi tests did not trigger errors",
        "id": "{count} uji SQLi tidak memicu error",
    },
    "check_summary.no_get_params": {
        "en": "No GET parameters to test",
        "id": "Tidak ada parameter GET untuk diuji",
    },
    "check_summary.redirect_found": {"en": "{count} open redirect(s) found", "id": "{count} open redirect ditemukan"},
    "check_summary.redirect_none": {"en": "No open redirect", "id": "Tidak ada open redirect"},
    "check_summary.no_redirect_params": {
        "en": "No redirect parameters found",
        "id": "Tidak ada parameter redirect yang ditemukan",
    },
    "check_summary.no_forms": {"en": "No forms on the page", "id": "Tidak ada form di halaman"},
    "check_summary.csrf_weak": {
        "en": "{weak} of {total} POST forms lack a CSRF token",
        "id": "{weak} dari {total} form POST tanpa token CSRF",
    },
    "check_summary.csrf_ok": {
        "en": "All POST forms show CSRF protection",
        "id": "Semua form POST memiliki indikasi proteksi CSRF",
    },
    "check_summary.tls_expired": {"en": "Certificate expired", "id": "Sertifikat kedaluwarsa"},
    "check_summary.tls_expiring": {
        "en": "Certificate expires in {days} days",
        "id": "Sertifikat kedaluwarsa dalam {days} hari",
    },
    "check_summary.tls_valid": {
        "en": "Certificate valid for {days} more days ({proto})",
        "id": "Sertifikat valid, berlaku {days} hari lagi ({proto})",
    },
    "check_summary.tls_hostname": {
        "en": "Hostname does not match SAN",
        "id": "Hostname tidak cocok dengan SAN",
    },
    "check_summary.tls_error": {"en": "TLS error: {error}", "id": "TLS error: {error}"},
    "check_summary.tls_skipped": {
        "en": "Target is not HTTPS, TLS check skipped",
        "id": "Target bukan HTTPS, pemeriksaan TLS dilewati",
    },
    "check_summary.dns_summary": {
        "en": "{a} A, {ns} NS, {mx} MX",
        "id": "{a} A, {ns} NS, {mx} MX",
    },
    "check_summary.dns_no_a": {"en": "No A/AAAA record", "id": "Tidak ada record A/AAAA"},
    "check_summary.dmarc_missing": {"en": "DMARC not found", "id": "DMARC tidak ditemukan"},
    "check_summary.dmarc_policy": {"en": "DMARC policy={policy}", "id": "DMARC policy={policy}"},
    "check_summary.ports_open": {
        "en": "{count} open port(s): {ports}",
        "id": "{count} port terbuka: {ports}",
    },
    "check_summary.ports_ok": {
        "en": "Reasonable open ports: {ports}",
        "id": "Port terbuka wajar: {ports}",
    },
    "check_summary.ports_none": {
        "en": "No configured ports are open",
        "id": "Tidak ada port dari daftar yang terbuka",
    },
    "check_summary.ports_skipped": {
        "en": "Port list is empty, port scan skipped",
        "id": "Daftar port kosong, pemindaian port dilewati",
    },
    "check_summary.subdomains_found": {
        "en": "{count} active subdomains detected",
        "id": "{count} subdomain aktif terdeteksi",
    },
    "check_summary.subdomains_none": {
        "en": "No common subdomains detected",
        "id": "Tidak ada subdomain umum yang terdeteksi",
    },
    "check_summary.skipped_limit": {
        "en": "Skipped: {reason}",
        "id": "Dilewati: {reason}",
    },
    "check_summary.failed": {"en": "Check failed: {error}", "id": "Check gagal: {error}"},

    # ---------------------------------------------------------------- laporan
    "report.title": {"en": "Pentest Report", "id": "Laporan Pentest"},
    "report.security_title": {"en": "Security Assessment Report", "id": "Laporan Pemindaian Keamanan"},
    "report.scan_info": {"en": "Scan Information", "id": "Informasi Pemindaian"},
    "report.summary": {"en": "Findings Summary", "id": "Ringkasan Temuan"},
    "report.results": {"en": "Check Results", "id": "Hasil Pemeriksaan"},
    "report.finding_details": {"en": "Finding Details", "id": "Detail Temuan"},
    "report.target_notes": {"en": "Target Notes", "id": "Catatan Target"},
    "report.no_findings": {"en": "No findings.", "id": "Tidak ada temuan."},
    "report.no_findings_scan": {
        "en": "No findings were recorded in this scan.",
        "id": "Tidak ada temuan yang tercatat pada pemindaian ini.",
    },
    "report.target_name": {"en": "Target name", "id": "Nama target"},
    "report.scan_id": {"en": "Scan ID", "id": "Scan ID"},
    "report.started": {"en": "Started", "id": "Waktu mulai"},
    "report.finished": {"en": "Finished", "id": "Waktu selesai"},
    "report.generated": {"en": "Report generated", "id": "Laporan dibuat"},
    "report.level": {"en": "Severity", "id": "Tingkat"},
    "report.count": {"en": "Count", "id": "Jumlah"},
    "report.check": {"en": "Check", "id": "Pemeriksaan"},
    "report.category": {"en": "Category", "id": "Kategori"},
    "report.summary_col": {"en": "Summary", "id": "Ringkasan"},
    "report.confidence": {"en": "Confidence", "id": "Keyakinan"},
    "report.location": {"en": "Location", "id": "Lokasi"},
    "report.evidence": {"en": "Evidence", "id": "Bukti"},
    "report.recommendation": {"en": "Recommendation", "id": "Rekomendasi"},
    "report.description": {"en": "Description", "id": "Deskripsi"},
    "report.technical_detail": {"en": "Technical details — {name}", "id": "Detail teknis — {name}"},
    "report.risky_zero": {
        "en": "No risky findings were identified in this scan.",
        "id": "Tidak ditemukan temuan berisiko pada pemindaian ini.",
    },
    "report.risky_found": {
        "en": "There are {risky} risky findings (critical {critical}, high {high}, medium {medium}, low {low}).",
        "id": "Terdapat {risky} temuan berisiko (kritis {critical}, tinggi {high}, sedang {medium}, rendah {low}).",
    },
    "report.footer": {
        "en": "This report was generated automatically by {app}. Scanning is non-destructive and may only be run against assets you own or have written permission to test. Findings marked \u201cfalse positive\u201d are still listed and require manual verification.",
        "id": "Laporan ini dibuat otomatis oleh {app}. Pemindaian bersifat non-destruktif dan hanya boleh dijalankan pada aset yang Anda miliki atau memiliki izin pengujian tertulis. Temuan berstatus \u201cpositif palsu\u201d tetap ditampilkan dan perlu diverifikasi manual.",
    },
    "report.generated_by": {
        "en": "Report generated by {app}. Use only on assets you own or have written permission to test.",
        "id": "Laporan dihasilkan oleh {app}. Gunakan hanya pada aset yang Anda miliki atau memiliki izin pengujian.",
    },
}
