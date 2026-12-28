# Changelog

Semua perubahan penting pada proyek ini didokumentasikan di file ini.
Format mengikuti [Keep a Changelog](https://keepachangelog.com/id/1.1.0/) dan
[Semantic Versioning](https://semver.org/lang/id/).

## [2.1.0] — 2026-12-28

Rilis **multi-bahasa**: antarmuka dan hasil pemindaian kini tersedia dalam
**English (default)** dan **Bahasa Indonesia**.

### Ditambahkan
- **Mesin i18n** (`app/i18n/`) dengan katalog ~400 kunci: `t("kunci", **params)`,
  resolver bahasa, dan helper render hasil scanner.
- **Pemilih bahasa** di header setiap halaman dan di menu **Settings → Language**.
- **Bahasa default: English**; Indonesia tersedia penuh untuk seluruh antarmuka.
- Urutan penentuan bahasa: cookie `aegira_lang` → `?lang=` → `Accept-Language` → default `en`.
- **Hasil pemindaian multibahasa**: temuan disimpan bersama kunci terjemahan
  (`title_key`, `description_key`, `recommendation_key`, `params`), sehingga satu scan
  dapat ditampilkan dalam bahasa berbeda **tanpa memindai ulang**.
- Nama & deskripsi **21 modul pemeriksaan** beserta seluruh judul/deskripsi/rekomendasi
  temuannya diterjemahkan ke dua bahasa.
- Laporan **Markdown** dan **PDF** mengikuti bahasa aktif, termasuk kop, tabel, dan penutup.
- Label tingkat keparahan, status check, status scan, status temuan, tingkat keyakinan,
  grade, dan kategori semuanya terlokalisasi.
- Migrasi database otomatis untuk menambah kolom kunci terjemahan pada tabel `findings`
  (database lama tetap berfungsi; teks tersimpan dipakai sebagai fallback).
- 10 tes baru: default Inggris, pengalihan bahasa dua arah, parameter `?lang=`,
  penolakan bahasa tak dikenal, kelengkapan kunci (UI & check), serta verifikasi output
  scan per bahasa. Total kini **33 tes**.

### Diubah
- `app/scanner/models.py`: `FindingDraft` kini berbasis `variant` + `params`, dan
  `CheckOutcome` membawa `summary_key`/`summary_params` alih-alih teks siap pakai.
- Seluruh modul `checks_*.py` mengembalikan kunci terjemahan (bukan teks Indonesia).
- `run_scan(conn, scan_id, lang)` menerima bahasa; `ScanRunner.submit()` meneruskannya
  sehingga teks hasil scan mengikuti bahasa pemilik scan.
- Versi aplikasi naik ke **2.1.0**.

### Diperbaiki
- `KeyError: 'label'` pada laporan Markdown/PDF setelah label dipindah ke `label_key`.
- `NameError` pada tabel pemeriksaan PDF (variabel loop menutupi alias terjemahan).
- Judul halaman Temuan dan Pengaturan masih berbahasa Indonesia pada mode Inggris.
- Error JS pada halaman Config dan Scan log (variabel terjemahan belum didefinisikan).

## [2.0.0] — 2026-12-28

Rilis "identitas baru": aplikasi berganti nama menjadi **Aegira** dengan logo SVG, favicon,
desain ulang dua tema (terang & gelap), halaman Pengaturan, dan panduan mode watch.

### Ditambahkan
- **Identitas baru Aegira** — nama dan tagline *Security Assessment Platform* diterapkan di
  seluruh antarmuka, laporan Markdown/PDF, user-agent pemindai, dan dokumentasi.
- **Logo SVG** perisai dengan huruf A geometris (`app/static/brand/mark.svg`), dipakai pada
  sidebar, header seluler, dan halaman login melalui komponen `_logo.html`.
- **Favicon lengkap**: SVG, ICO multi-ukuran (16/32/48/64), `apple-touch-icon.png`,
  ikon PWA 192/512, dan `site.webmanifest`. Diturunkan otomatis lewat `scripts/build_icons.py`.
- **Dukungan tema terang & gelap** untuk seluruh halaman. Default **mengikuti sistem**
  (`prefers-color-scheme`), dapat diganti ke Terang/Gelap.
- **Pengalih tema** di header (menu tiga opsi) dan **halaman Pengaturan** baru
  (`/settings`) berisi pemilih tema, pratinjau langsung, serta ringkasan akun & aplikasi.
- Pilihan tema disimpan di `localStorage` + cookie `aegira_theme`, diterapkan sebelum paint
  sehingga tidak ada kedipan, dan diperbarui otomatis saat pengaturan sistem berubah.
- **Mode watch** pada `run.py`: flag `--watch` (debug + auto-reload) dan `--open-browser`.
- README: bagian "Mode watch (auto-reload saat develop)" dengan tiga cara menjalankan
  beserta tabel perilaku reload untuk Python, template, dan aset statis.

### Diubah
- **Desain ulang antarmuka**: latar terang bersih dengan kartu berbayang halus, varian gelap
  mempertahankan gaya slate. Sidebar menambah menu Pengaturan dan menampilkan logo.
- Skrip migrasi tema (`scripts/theme_migrate.py`) mengonversi kelas bertema gelap menjadi
  pasangan terang + `dark:` secara idempoten.
- Kontras seluruh teks disetel memenuhi **WCAG AA** pada kedua tema (diukur otomatis;
  rasio terendah 4.55:1).
- Nama berkas database menjadi `data/aegira.sqlite3` (dari `data/pentestkit.sqlite3`).
- Versi aplikasi naik ke **2.0.0**.

### Diperbaiki
- Tiga kondisional Jinja rusak pada dasbor dan detail website (`{% elif %}` tanpa ekspresi
  pembanding) yang membuat halaman gagal dirender.
- `g` tidak terimpor pada `routes.py` sehingga halaman Pengaturan gagal dimuat.
- Cookie tema tidak tersimpan saat respons berupa redirect; kini dipasang langsung pada respons.
- Label abu-abu yang terlalu redup di mode gelap (rasio < 3:1) diperbaiki.
- `run.py --debug` sebelumnya mematikan reloader; kini perilaku watch dipisah lewat `--watch`.

### Catatan
- 23 tes otomatis (dari 14) menambahkan cakupan tema default-sistem, penyimpanan pilihan tema,
  penolakan nilai tema tidak sah, halaman Pengaturan, serta ketersediaan logo & favicon.

## [1.1.0] — 2026-12-28

### Ditambahkan
- **Laporan PDF per scan** (`GET /scans/<id>/report.pdf`) yang digenerate dengan ReportLab.
  Isi: kop berwarna, kartu skor/grade/jumlah temuan/check, informasi pemindaian, catatan target,
  tabel ringkasan temuan per tingkat keparahan, tabel seluruh pemeriksaan (status, skor, ringkasan),
  detail teknis tiap check, dan uraian lengkap setiap temuan (deskripsi, bukti termonospace,
  rekomendasi, lokasi), dengan kop dan nomor halaman di setiap halaman.
- Tombol **Unduh PDF** di halaman detail scan (desktop & mobile) dan tombol **PDF** di
  halaman detail website (kartu hasil scan dan riwayat scan).
- Nama file unduhan deskriptif: `laporan-<nama-target>-scan-<id>.pdf`.
- Font DejaVu dideteksi otomatis agar karakter Unicode tampil benar (fallback ke Helvetica).
- Regenerasi PDF gagal ditangani: pengguna dikembalikan ke halaman scan dengan pesan error.
- Tiga tes baru: unduh & validasi isi PDF, proteksi login/404, dan keberadaan tombol PDF di UI.

### Diubah
- Versi aplikasi naik ke **1.1.0**.
- `requirements.txt`: menambah `reportlab` dan `pypdf` (untuk tes).

## [1.0.0] — 2026-12-28

Rilis pertama. Aplikasi dashboard pentest web lengkap dengan backend Flask,
UI Tailwind, dan penyimpanan SQLite.

### Ditambahkan

**Autentikasi & keamanan aplikasi**
- Login admin dengan password ter-hash (Werkzeug PBKDF2) dan seed akun otomatis `admin` / `admin123`.
- Proteksi CSRF pada seluruh form POST (`csrf_protect`) dan token per sesi.
- Session cookie `HttpOnly`, `SameSite=Lax`, umur 12 jam.
- Halaman ganti password dengan peringatan bila masih memakai password default.
- Kredensial awal dapat dikonfigurasi lewat `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `SECRET_KEY`.

**Dashboard**
- Kartu ringkasan: website terdaftar, pemindaian selesai, temuan berisiko, skor rata-rata + grade.
- Empat grafik Chart.js: tren skor (garis), distribusi temuan (donut), status pemeriksaan (bar),
  dan skor per kategori (radar).
- Daftar website paling berisiko dan tabel pemindaian terbaru.
- Banner status pemindaian berjalan.
- Endpoint `GET /api/dashboard` untuk data ringkas berformat JSON.

**Manajemen website**
- Halaman daftar website dengan pencarian instan di sisi klien.
- Tombol **+ Tambah Website** dengan validasi URL, normalisasi skema, dan cek duplikat.
- Aksi **Detail**, **Config**, dan **Jalankan Scan** pada setiap kartu.
- Indikator loading (spinner) + progress bar untuk website yang sedang dipindai di background,
  diperbarui lewat polling status scan.
- Badge grade A–F, jumlah temuan berisiko, dan waktu scan terakhir.
- Halaman detail website: ringkasan skor, catatan, riwayat scan, daftar pemeriksaan, temuan terbaru,
  panel pemindaian langsung (progres, check aktif, log realtime), dan hapus website.
- Halaman konfigurasi per website: timeout, batas request, User-Agent, verifikasi TLS, daftar port,
  path tambahan, serta pemilihan check per kategori dengan tombol pilih semua/kosongkan.

**Engine pemindaian**
- 21 pemeriksaan non-destruktif dalam 6 kategori:
  - `recon`: konektivitas & respons HTTP, pemaksaan HTTPS, fingerprint teknologi, robots.txt & security.txt.
  - `headers`: header keamanan (HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy),
    atribut cookie (Secure/HttpOnly/SameSite), kebijakan CORS, metode HTTP, mixed content.
  - `exposure`: file sensitif terbuka (`.env`, `.git`, backup, dump SQL, `id_rsa`, dsb.), directory listing,
    error page & stack trace.
  - `web`: XSS reflected, SQL injection error-based, open redirect, proteksi CSRF pada form.
  - `infra`: sertifikat TLS (kedaluwarsa, SAN), record DNS, SPF, DMARC.
  - `network`: pemindaian port terbuka multi-thread, enumerasi subdomain via DNS.
- `ScanRunner` menjalankan scan di daemon thread dengan koneksi SQLite sendiri per scan.
- Batas `max_requests` per scan, timeout per request, serta penanganan error per check tanpa
  menghentikan keseluruhan pemindaian.
- Skor berbobot 0–100 dan pemetaan grade A–F.
- Log pemindaian tersimpan di tabel `scan_logs` dan dapat dipantau realtime.

**Temuan & laporan**
- Halaman temuan global dengan filter tingkat keparahan, status, website, dan opsi "hanya scan terakhir".
- Perubahan status temuan: terbuka, terkonfirmasi, positif palsu, sudah diperbaiki.
- Setiap temuan memuat deskripsi, bukti, rekomendasi, lokasi, dan tingkat keyakinan.
- Generator laporan Markdown per scan yang dapat diunduh (`/scans/<id>/report`).
- Sensor otomatis nilai yang menyerupai rahasia pada bukti (redaksi token/password).

**Infrastruktur**
- Skema SQLite lengkap: `users`, `websites`, `scans`, `check_results`, `findings`, `scan_logs`, `settings`
  dengan indeks dan foreign key.
- Mode WAL, `busy_timeout` 30 detik, dan `check_same_thread=False` untuk akses multi-thread.
- Aset Tailwind CSS dan Chart.js di-vendor lokal sehingga berjalan tanpa internet.
- Server produksi ringan memakai Waitress (fallback ke server Flask bila tidak tersedia).
- Script `scripts/seed_demo.py` untuk mengisi data demo dari target lokal yang sengaja rentan.
- Script `scripts/verify_ui.py` untuk verifikasi UI end-to-end dan screenshot (Playwright).
- 14 tes otomatis (pytest) mencakup autentikasi, CSRF, CRUD, konfigurasi, skor, alur scan
  end-to-end, deteksi temuan, laporan, filter temuan, dan ganti password.
- Dokumentasi: `README.md`, `CHANGELOG.md`, `TODO.md`, serta halaman **Daftar Check** di aplikasi.

### Catatan keamanan
- Seluruh pemeriksaan bersifat non-destruktif; tidak ada eksploitasi atau pengubahan data pada target.
- Aplikasi menampilkan peringatan etika pada halaman tambah website dan daftar check.
- Pemeriksaan hanya dijalankan pada target yang didaftarkan sendiri oleh pengguna.
