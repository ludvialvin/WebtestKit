# Aegira

Dashboard pengujian keamanan web (pentest) berbasis **Python + Flask** dengan UI **Tailwind CSS**.
Aplikasi ini menjalankan pemeriksaan keamanan non-destruktif terhadap website yang Anda daftarkan,
menyimpan seluruh hasil di **SQLite**, dan menampilkannya dalam dashboard bergrafik.

> ⚠️ **Etika & legalitas.** Gunakan hanya pada aset yang Anda miliki atau yang Anda punya izin
> pengujian tertulis. Seluruh pemeriksaan di sini bersifat *non-destruktif*: tidak ada eksploitasi,
> brute force, atau pengubahan data. Anda bertanggung jawab penuh atas penggunaan alat ini.

---

## Identitas visual

**Aegira** — dari kata *aegis* (perisai pelindung), dengan tagline **Security Assessment Platform**.

Logo berupa perisai bersudut membulat dengan huruf **A** bergaya geometris dan garis horizontal
(warna cyan → biru → indigo), melambangkan lapisan pertahanan yang diperiksa secara menyeluruh.

| Aset | Lokasi |
| --- | --- |
| Logo SVG (utama) | `app/static/brand/mark.svg` |
| Favicon SVG | `app/static/favicon.svg` |
| Favicon ICO (16/32/48/64) | `app/static/favicon.ico` |
| Apple touch icon | `app/static/apple-touch-icon.png` |
| Ikon PWA | `app/static/icon-192.png`, `icon-512.png` |
| Manifest | `app/static/site.webmanifest` |

Ikon diturunkan otomatis dari logo SVG agar konsisten di semua ukuran:

```bash
.venv/bin/python -m pip install pillow playwright
.venv/bin/python -m playwright install chromium
.venv/bin/python scripts/build_icons.py   # menulis ulang favicon.ico, PNG, dan apple-touch-icon
```

### Tema terang & gelap
- Tema **default mengikuti sistem** (`prefers-color-scheme`), tanpa kedipan saat halaman dimuat.
- Pilihan tersimpan di `localStorage` **dan** cookie `aegira_theme`, sehingga server dan klien
  menampilkan tema yang sama sejak render pertama.
- Pengalih tema tersedia di header setiap halaman; pengaturan lengkap ada di menu **Pengaturan**.
- Saat mode "Ikuti sistem" aktif, perubahan tema OS langsung diikuti tanpa memuat ulang halaman.
- Seluruh teks telah diukur memenuhi **kontras WCAG AA** pada kedua tema.

### Multi-bahasa (English / Bahasa Indonesia)
- **Default: English.** Bahasa Indonesia tersedia penuh untuk seluruh antarmuka.
- Pengalih bahasa ada di header setiap halaman, dan pemilihan lengkapnya di menu **Settings → Language**.
- Urutan penentuan bahasa: cookie `aegira_lang` → parameter `?lang=id|en` → header
  `Accept-Language` peramban → default **en**.
- Pilihan tersimpan di cookie, sehingga langsung terpakai pada render berikutnya.
- **Hasil pemindaian ikut multibahasa.** Setiap temuan disimpan bersama kunci terjemahannya,
  sehingga laporan lama dapat ditampilkan dalam bahasa lain tanpa memindai ulang:
  satu scan yang sama bisa dibaca dalam bahasa Inggris maupun Indonesia.
- Laporan Markdown dan PDF mengikuti bahasa aktif saat diunduh.
- Nama & deskripsi 21 modul pemeriksaan, label tingkat/status/grade/kategori, serta pesan
  validasi semuanya diterjemahkan (lebih dari 400 kunci di `app/i18n/`).
- Menambah bahasa baru: tambahkan kode pada `LANGUAGES` di `app/i18n/catalog.py`, lalu isi
  terjemahan untuk setiap kunci. Tes `test_every_catalog_key_has_both_languages` akan
  menandai kunci yang belum lengkap.

---

## Fitur

### Multi-bahasa
- Antarmuka **English** (default) dan **Bahasa Indonesia**, dapat diganti dari header atau
  halaman Settings. Pilihan tersimpan pada cookie dan langsung berlaku.
- Hasil pemindaian, laporan Markdown, serta PDF ikut mengikuti bahasa yang dipilih.

### Dashboard
- Kartu ringkasan: jumlah website, pemindaian selesai, temuan berisiko, dan skor rata-rata + grade.
- **Grafik (Chart.js):**
  - Garis **tren skor** 14 pemindaian terakhir.
  - **Donut distribusi temuan** per tingkat keparahan.
  - **Bar status pemeriksaan** (lulus/peringatan/gagal/info/error).
  - **Radar skor per kategori** pemeriksaan.
- Daftar **website paling berisiko** dan **pemindaian terbaru**.
- Banner status bila ada pemindaian yang sedang berjalan.

### Websites
- Daftar seluruh target yang pernah/sedang diuji, dengan pencarian instan (client-side).
- Tombol **+ Tambah Website**.
- Setiap kartu punya aksi **Detail**, **Config**, dan **Jalankan Scan**.
- **Ikon loading + progress bar** muncul otomatis pada website yang sedang dipindai di background
  (progres diperbarui lewat polling `/scans/<id>/status`).
- Badge grade (A–F), jumlah temuan berisiko, dan waktu scan terakhir.

### Halaman Detail Website
- Ringkasan skor terakhir + grade, host, tanggal daftar, catatan, dan tombol hapus.
- Panel **pemindaian langsung**: progress, check yang sedang berjalan, dan log realtime.
- Kartu 5 tingkat keparahan temuan, daftar pemeriksaan, temuan terbaru, dan riwayat pemindaian.
- Unduh **laporan Markdown** dan **laporan PDF** per scan — PDF berisi kop, skor & grade, tabel ringkasan temuan, tabel hasil seluruh pemeriksaan, detail teknis, dan uraian tiap temuan (deskripsi, bukti, rekomendasi).

### Konfigurasi per Website (`Config`)
- Timeout, batas request, User-Agent, verifikasi TLS.
- Daftar port yang dipindai dan path tambahan untuk uji file sensitif.
- Pemilihan check per kategori (pilih semua / kosongkan), dengan bobot tiap check.

### Pemeriksaan (41 check, 6 kategori)

| Kategori | Check |
| --- | --- |
| **recon** | Konektivitas & respons HTTP, pemaksaan HTTPS, fingerprint teknologi, robots.txt & security.txt, WAF/CDN detection, sitemap & tautan internal |
| **headers** | Header keamanan, atribut cookie, kebijakan CORS, metode HTTP, mixed content, cache policy, host header injection, clickjacking |
| **exposure** | File sensitif, directory listing, error page & stack trace, file sensitif, bucket penyimpanan terbuka, komponen rentan (CVE lokal) |
| **web** | XSS reflected (lama & mendalam), SQLi error/boolean/time mendalam, SSTI, command injection, LFI, CRLF, open redirect, CSRF, JWT, GraphQL, basic auth hardening |
| **infra** | Sertifikat TLS, record DNS, SPF, DMARC, CAA, DNSSEC, zone transfer (AXFR) |
| **network** | Port terbuka multi-thread, enumerasi subdomain, subdomain takeover (CNAME) |

Setiap check menghasilkan status (`pass`/`warn`/`fail`/`info`/`error`), skor, ringkasan, dan detail JSON.
Skor akhir 0–100 dihitung berbobot dan dipetakan ke grade A–F.

### Temuan
- Halaman temuan global dengan filter tingkat, status, website, dan opsi "hanya scan terakhir".
- Setiap temuan menampilkan deskripsi, bukti, rekomendasi, dan lokasi.
- Status temuan dapat diubah: terbuka, terkonfirmasi, positif palsu, sudah diperbaiki.

### Mesin injeksi mendalam (crawler + multi-teknik)
- **Crawler BFS** (`app/scanner/crawler.py`): menelusuri tautan & form pada origin yang sama dengan batas
  `crawl_depth` dan `crawl_max_urls` — bukan lagi hanya 12 tautan halaman utama.
- **XSS kontekstual** (`injection_xss_deep`): payload dipilih sesuai konteks (teks/atribut/`<script>`),
  token verifikasi berupa identifier unik, hanya melapor bila tag berbahaya terpantul utuh (tidak di-encode).
- **SQLi mendalam** (`injection_sqli_deep`): error-based multi-dialek, boolean-based (perbandingan respons
  TRUE/FALSE), dan time-based opsional (`sqli_time_based`).
- **SSTI** (`injection_ssti`): evaluasi ekspresi `{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`.
- **Command injection** (`injection_command`): echo/time-based non-destruktif pada parameter numerik.
- **Path traversal / LFI** (`injection_lfi`): pola isi file (`/etc/passwd`, `win.ini`) pada parameter file/path.
- **CRLF / header injection** (`injection_crlf`): injeksi header via parameter.
- **Scan terautentikasi**: `auth_cookie` (string cookie) dan `auth_headers` (header baris `Nama: nilai`)
  per website — dipakai crawler & semua check untuk menguji area di balik login.
- Semua check injeksi dapat dimatikan lewat `active_injection` di halaman Config.
- Check XSS/SQLi lama kini nonaktif default (digantikan versi mendalam), tetap tersedia untuk kompatibilitas.

### Penjadwalan, notifikasi & perbandingan
- **Penjadwalan scan otomatis** (tiap jam / harian / mingguan) lewat scheduler di thread latar;
  jadwal diatur di halaman Config website. Scan terjadwal ditandai `trigger='schedule'`.
- **Notifikasi** saat scan selesai: email (SMTP), webhook Slack, Discord, atau webhook generik.
  Ambang keparahan per kanal (default `critical`), ada tombol "Send test".
- **Perbandingan antar scan** (`/scans/<id>/compare`): temuan baru, tetap ada, dan membaik
  (fixed). Positif palsu tidak dihitung.

### Multi-user, audit & operasional
- **Peran**: admin (akses penuh), auditor (scan + edit), viewer (hanya-baca). Pengelolaan akun di `/users`.
- **Audit log** aktivitas pengguna (`/users/audit`).
- **API Keys** untuk REST API (`/users/api-keys`), batas 60 permintaan/menit per kunci.
- **Backup & restore** database lewat UI + **kebijakan retensi** sederhana (`/users/backup`).
- **CLI headless**: `python -m app.cli scan <url>` (opsi `--checks`, `--lang`, `--output`).
- **REST API v1** (`/api/v1`) dengan header `X-API-Key`.

### UI lanjutan
- Ekspor temuan **CSV/JSON** mengikuti filter aktif.
- **Papan kanban temuan** (drag & drop status) di `/findings/kanban`.
- **Bookmark website** (pin) di daftar website.
- **Papan monitor langsung** semua scan berjalan di `/monitor`.
- Grafik tambahan: **heatmap temuan** (kategori × scan) dan **tren skor per website**.
- **Syntax highlighting** JSON/bukti di halaman detail scan.

### Keamanan aplikasi
- Login admin (password di-hash dengan Werkzeug PBKDF2).
- Proteksi CSRF pada seluruh form POST.
- Session cookie `HttpOnly` + `SameSite=Lax`, umur 12 jam.
- Halaman ganti password bawaan dengan peringatan bila masih memakai password default.
- Setiap scan berjalan di thread terpisah dengan koneksi SQLite sendiri.
- Preferensi tema disimpan pada cookie non-`HttpOnly` (hanya berisi nama tema) agar klien dapat
  menerapkannya sebelum render pertama; tidak ada data sensitif di dalamnya.

---

## Persiapan

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

> Tip: gunakan `.venv/bin/python -m pip ...` (bukan `.venv/bin/pip`) agar tetap bekerja
> meskipun folder `.venv` pernah dipindahkan dari lokasi lain.

## Menjalankan

```bash
.venv/bin/python run.py                 # http://127.0.0.1:5000
.venv/bin/python run.py --port 8080     # port kustom
.venv/bin/python run.py --host 0.0.0.0  # dengarkan semua interface
.venv/bin/python run.py --debug         # mode debug Flask
.venv/bin/python run.py --reset-db      # hapus database lalu buat ulang (destruktif)
```

### Mode watch (auto-reload saat develop)

Jalankan server dengan **watch mode** agar setiap perubahan kode Python, template HTML,
atau aset statis langsung diterapkan tanpa restart manual:

```bash
# Opsi 1 — bawaan Flask (paling sederhana)
.venv/bin/python run.py --debug --port 5000

# Opsi 2 — watchman berkecepatan tinggi (disarankan untuk proyek aktif)
.venv/bin/python -m pip install watchdog
.venv/bin/python -m flask --app app:create_app --debug run --port 5000

# Opsi 3 — auto-reload + buka browser otomatis
.venv/bin/python -m pip install watchdog
.venv/bin/python run.py --debug --watch --open-browser
```

Yang perlu diketahui tentang watch mode:

| Perubahan | Perilaku |
| --- | --- |
| File Python (`app/`, `run.py`) | Proses di-reload otomatis. |
| Template Jinja (`.html`) | Langsung terpakai pada permintaan berikutnya (Flask memuat ulang template di mode debug). |
| Aset statis (CSS/JS/gambar) | Perlu refresh peramban; gunakan cache-busting atau hard-reload (`Ctrl+Shift+R`). |
| `requirements.txt` | Tetap harus install ulang manual lalu restart. |

> Catatan: watch mode mematikan server WSGI produksi (Waitress) dan memakai server
> pengembangan Flask. Jangan pakai `--debug` di lingkungan produksi.

### Menjalankan tanpa watch (produksi)

```bash
.venv/bin/python run.py --host 0.0.0.0 --port 5000
```

Perintah ini memakai Waitress (bila terpasang) dengan 8 thread dan tanpa auto-reload.

Saat pertama dijalankan, aplikasi otomatis membuat database, skema, dan akun admin:

| | |
| --- | --- |
| **Username** | `admin` |
| **Password** | `admin123` |

> Ganti password default segera lewat menu **Keamanan Akun** di sidebar.

Anda dapat menyesuaikan kredensial awal lewat variabel lingkungan `ADMIN_USERNAME`,
`ADMIN_PASSWORD`, dan `SECRET_KEY`.

## Docker

```bash
# Siapkan secret di .env atau environment
echo "SECRET_KEY=$(openssl rand -hex 32)" > .env

docker compose up -d --build
# Aplikasi: http://localhost:8000  (reverse proxy TLS lewat Caddy di 80/443)
```

- `Dockerfile` memakai python:3.11-slim, user non-root, healthcheck.
- `docker-compose.yml`: service `aegira` + `caddy` (TLS otomatis, ganti domain di `deploy/Caddyfile`).
- Data persisten di volume `aegira-data` (`/app/data`).

## Headless CLI

```bash
.venv/bin/python -m app.cli scan https://example.com --checks http_reachability,security_headers --lang en --output hasil.json
.venv/bin/python -m app.cli migrate --db data/aegira.sqlite3
```

## REST API

Semua endpoint `/api/v1/*` memerlukan header `X-API-Key` (buat kunci di `/users/api-keys`).
Contoh:

```bash
curl -H "X-API-Key: aeg_..." http://127.0.0.1:5000/api/v1/websites
curl -X POST -H "X-API-Key: aeg_..." -H "Content-Type: application/json" \
     -d '{"url":"https://example.com"}' http://127.0.0.1:5000/api/v1/websites
curl -X POST -H "X-API-Key: aeg_..." http://127.0.0.1:5000/api/v1/websites/1/scan
```

Endpoint: `GET/POST /websites`, `GET /websites/<id>/scans`, `POST /websites/<id>/scan`,
`GET /scans/<id>`, `GET /findings`, `GET /check` (health). Batas 60 req/menit per kunci.

## PostgreSQL (opsional)

SQLite adalah default. Untuk tim, PostgreSQL didukung lewat variabel lingkungan:

```bash
export DATABASE_URL="postgresql://user:password@host:5432/aegira"
```

Saat `DATABASE_URL` diset, lapisan `app/db_compat.py` memakai psycopg2 (placeholder `?`
diterjemahkan ke `%s`). Skema dasar dibuat otomatis seperti SQLite. Fitur yang khusus SQLite
(backup `VACUUM INTO`) perlu penyesuaian.

## Tailwind build

Template memakai CSS terkompilasi (`app/static/css/tailwind.css`) agar ringan dan tanpa CDN.
Bila file itu belum ada, template otomatis jatuh ke Play CDN (`vendor/tailwind.js`).
Bangun ulang setelah mengubah kelas:

```bash
bash scripts/build_tailwind.sh        # memerlukan Node.js + npx (tailwindcss@3.4.16)
```

## Pengujian

```bash
.venv/bin/python -m pytest -q
```

**77 tes** mencakup: autentikasi, multi-user & peran, CSRF, CRUD website, konfigurasi,
skor, scan end-to-end, temuan, laporan Markdown/PDF, tema & i18n, penjadwalan, notifikasi,
perbandingan scan, ekspor, kanban, pin, monitor, syntax highlighting, CLI, REST API + rate limit,
backup/restore, retensi, plus tes berbasis fixture untuk modul check dan uji beban ringan.

Audit aksesibilitas (Playwright):

```bash
.venv/bin/python scripts/audit_a11y.py http://127.0.0.1:5000
```

## Data demo

Untuk mencoba dashboard dengan data nyata (target lokal yang sengaja rentan):

```bash
.venv/bin/python scripts/seed_demo.py
```

Script ini menjalankan server target di `127.0.0.1` (hanya loopback), memindainya, lalu
menyimpan hasilnya ke database sehingga grafik dan temuan langsung terisi.

## Struktur proyek

```
pentest/
├── app/
│   ├── __init__.py          # application factory
│   ├── auth.py              # login, CSRF, peran & permission_required, audit()
│   ├── constants.py         # label & warna (i18n key)
│   ├── db.py                # skema SQLite & seed admin
│   ├── db_compat.py         # adaptor PostgreSQL (DATABASE_URL)
│   ├── migrations.py        # migrasi skema berversi (schema_migrations)
│   ├── pdf.py               # generator laporan PDF (ReportLab)
│   ├── report.py            # generator laporan Markdown
│   ├── routes.py            # dashboard, websites, scan, temuan, monitor, export
│   ├── services.py          # query statistik, detail, perbandingan scan, heatmap
│   ├── users.py             # manajemen pengguna, audit log, API key, backup
│   ├── scheduler.py         # scheduler scan otomatis (hourly/daily/weekly)
│   ├── notifications.py     # notifikasi email & webhook (Slack/Discord/generic)
│   ├── api_v1.py            # REST API v1 dengan kunci API + rate limit
│   ├── cli.py               # CLI headless (python -m app.cli scan)
│   ├── backup.py            # backup VACUUM INTO, restore, retensi data
│   ├── highlight.py         # syntax highlighting JSON & bukti (filter Jinja)
│   ├── theme.py             # preferensi tema (cookie, default sistem)
│   ├── i18n/                # mesin multi-bahasa (~750 kunci)
│   ├── scanner/
│   │   ├── engine.py        # menjalankan check + ScanRunner (antrean prioritas)
│   │   ├── probe.py         # HttpProbe + CheckContext
│   │   ├── http_utils.py    # helper HTTP/DNS/HTML
│   │   ├── registry.py      # registrasi & sanitasi konfigurasi
│   │   ├── cve_db.py        # basis data CVE lokal + pencocok versi
│   │   └── checks_*.py      # modul pemeriksaan (35 check, 6 kategori)
│   ├── static/
│   │   ├── brand/mark.svg   # logo utama
│   │   ├── css/tailwind.css # Tailwind terkompilasi (build)
│   │   ├── favicon.svg|ico  # favicon
│   │   └── vendor/          # Chart.js & fallback Tailwind
│   └── templates/           # Jinja2 + Tailwind
├── scripts/
│   ├── seed_demo.py         # isi data demo
│   ├── build_icons.py       # bangun ulang favicon/ikon dari SVG
│   ├── build_tailwind.sh    # kompilasi CSS Tailwind
│   ├── audit_a11y.py        # audit aksesibilitas (Playwright)
│   ├── verify_ui.py         # verifikasi UI + screenshot
│   └── theme_migrate.py     # migrasi kelas tema
├── tests/
│   ├── conftest.py          # fixture app/client bersama
│   ├── scanner_fixtures.py  # MockProbe + FakeResponse
│   ├── test_app.py          # tes fitur utama
│   ├── test_checks_fixture.py # tes check berbasis fixture
│   └── test_load.py         # uji beban ringan
├── deploy/Caddyfile         # contoh reverse proxy TLS
├── Dockerfile
├── docker-compose.yml
├── .github/workflows/ci.yml # CI: lint + format + pytest
├── .pre-commit-config.yaml
├── pyproject.toml           # konfigurasi ruff/pytest
├── tailwind.config.js
├── data/                    # database SQLite & backup (dibuat otomatis)
├── run.py
├── requirements.txt
├── README.md
├── CHANGELOG.md
└── TODO.md
```

## Aset frontend

Tailwind Play CDN dan Chart.js di-*vendor* ke `app/static/vendor/` agar aplikasi berjalan
tanpa akses internet. Konfigurasi tema Tailwind berada langsung di `app/templates/base.html`.

## Catatan teknis

- Database: `data/aegira.sqlite3` (mode WAL, foreign key aktif, `busy_timeout` 30 detik).
- Tabel: `users`, `websites`, `scans`, `check_results`, `findings`, `scan_logs`, `settings`.
- Scan berjalan di daemon thread; bila proses mati di tengah jalan, `ScanRunner.mark_orphans()`
  dapat dipakai untuk menandai scan yang menggantung.
- Batas `max_requests` per scan mencegah pemindaian yang terlalu agresif.
- Header respons disensor: nilai yang menyerupai rahasia di-redact sebelum disimpan sebagai bukti.

## Referensi fitur

Ide pemeriksaan diadaptasi dan disederhanakan dari proyek komunitas
[OpenSecurity](https://github.com/M4-Community/OpenSecurity) (kategori spesialis: XSS, SQLi, auth,
authz, CSRF, file, misconfig), lalu ditambah pemeriksaan DNS/TLS/port/subdomain dan analisis
header keamanan agar sesuai dengan kebutuhan dashboard web.
