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

### Pemeriksaan (21 check, 6 kategori)

| Kategori | Check |
| --- | --- |
| **recon** | Konektivitas & respons HTTP, pemaksaan HTTPS, fingerprint teknologi, robots.txt & security.txt |
| **headers** | Header keamanan (HSTS/CSP/X-Frame-Options/nosniff/Referrer-Policy/Permissions-Policy), atribut cookie, kebijakan CORS, metode HTTP, mixed content |
| **exposure** | File sensitif terbuka (`.env`, `.git/HEAD`, `phpinfo.php`, `id_rsa`, dump SQL, …), directory listing, error page & stack trace |
| **web** | XSS reflected, SQL injection error-based, open redirect, proteksi CSRF pada form |
| **infra** | Sertifikat TLS (kedaluwarsa/SAN), record DNS, SPF, DMARC |
| **network** | Pemindaian port terbuka (multi-thread), enumerasi subdomain |

Setiap check menghasilkan status (`pass`/`warn`/`fail`/`info`/`error`), skor, ringkasan, dan detail JSON.
Skor akhir 0–100 dihitung berbobot dan dipetakan ke grade A–F.

### Temuan
- Halaman temuan global dengan filter tingkat, status, website, dan opsi "hanya scan terakhir".
- Setiap temuan menampilkan deskripsi, bukti, rekomendasi, dan lokasi.
- Status temuan dapat diubah: terbuka, terkonfirmasi, positif palsu, sudah diperbaiki.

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

## Data demo

Untuk mencoba dashboard dengan data nyata (target lokal yang sengaja rentan):

```bash
.venv/bin/python scripts/seed_demo.py
```

Script ini menjalankan server target di `127.0.0.1` (hanya loopback), memindainya, lalu
menyimpan hasilnya ke database sehingga grafik dan temuan langsung terisi.

## Pengujian

```bash
.venv/bin/python -m pytest -q
```

**33 tes** mencakup: autentikasi, proteksi CSRF, CRUD website, penyimpanan konfigurasi,
perhitungan skor, alur pemindaian background end-to-end ke target lokal yang sengaja rentan,
deteksi temuan nyata (header hilang, `.env` terbuka, XSS, SQLi), unduh laporan Markdown & PDF,
filter temuan, ganti password, tema terang/gelap (default mengikuti sistem), halaman Pengaturan,
logo & favicon, serta **multi-bahasa**: default Inggris, pengalihan ke Indonesia, penolakan
bahasa tak dikenal, kelengkapan kunci terjemahan (UI + 21 modul check), dan verifikasi bahwa
satu scan yang sama tampil berbeda bahasa tanpa memindai ulang.

## Struktur proyek

```
pentest/
├── app/
│   ├── __init__.py          # application factory
│   ├── auth.py              # login, CSRF, ganti password
│   ├── constants.py         # label & warna (severity, status, kategori)
│   ├── db.py                # skema SQLite & seed admin
│   ├── pdf.py               # generator laporan PDF (ReportLab)
│   ├── theme.py             # preferensi tema (cookie, default sistem)
│   ├── i18n/                # mesin multi-bahasa
│   │   ├── __init__.py      # t(), resolver bahasa, render hasil scanner
│   │   ├── catalog.py       # kunci UI (English/Indonesia)
│   │   └── checks_catalog.py# kunci 21 modul pemeriksaan
│   ├── report.py            # generator laporan Markdown
│   ├── routes.py            # dashboard, websites, scan, temuan, check
│   ├── services.py          # query statistik & detail
│   ├── scanner/
│   │   ├── engine.py        # menjalankan check + ScanRunner background
│   │   ├── probe.py         # HttpProbe + CheckContext
│   │   ├── http_utils.py    # helper HTTP/DNS/HTML
│   │   ├── registry.py      # registrasi & sanitasi konfigurasi
│   │   └── checks_*.py      # modul pemeriksaan per kategori
│   ├── static/
│   │   ├── brand/mark.svg   # logo utama
│   │   ├── favicon.svg|ico  # favicon
│   │   └── vendor/          # Tailwind & Chart.js (lokal, tanpa CDN)
│   └── templates/           # Jinja2 + Tailwind
├── scripts/
│   ├── seed_demo.py         # isi data demo
│   ├── theme_migrate.py     # migrasi kelas tema gelap -> terang + dark:
│   └── verify_ui.py         # verifikasi UI + screenshot (Playwright)
├── tests/test_app.py
├── data/                    # database SQLite (dibuat otomatis)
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
