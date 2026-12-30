# TODO

Daftar rencana pengembangan Aegira. Urutan menandakan prioritas kasar.

## Segera (next up)

- [x] **Export laporan PDF** selain Markdown (ReportLab, A4, lengkap dengan tabel pemeriksaan dan detail temuan).
- [x] **Penjadwalan scan otomatis** (harian/mingguan) dengan riwayat tren jangka panjang.
- [x] **Notifikasi** hasil scan (email/webhook Slack & Discord) ketika ditemukan temuan kritis.
- [x] **Perbandingan antar scan** untuk menandai temuan baru, temuan yang membaik, dan yang tetap ada.
- [x] **Multi-bahasa** (English default + Bahasa Indonesia) untuk UI, hasil scan, dan laporan.
- [x] **Autentikasi multi-user** dengan peran (admin, auditor, hanya-baca) dan audit log aktivitas pengguna.

## Pemeriksaan tambahan

- [x] **Subdomain takeover** sederhana (deteksi CNAME menggantung ke layanan yang tidak diklaim).
- [x] **Pemeriksaan JWT** (algoritma `none`, tanpa verifikasi tanda tangan, klaim kedaluwarsa).
- [x] **Deteksi WAF/CDN** dan pencatatan rate limiting pada target.
- [x] **Analisis `sitemap.xml` dan tautan internal** untuk memperluas cakupan crawling.
- [x] **Deteksi komponen rentan (versi)** berdasarkan fingerprint teknologi terhadap basis data CVE lokal.
- [x] **Uji klikjacking berbasis frame-ancestors CSP** dalam iframe sungguhan.
- [x] **Pemeriksaan kebijakan cache** pada respons yang mengandung data sensitif.
- [x] **Uji host header injection** dan deteksi cache poisoning sederhana.
- [x] **Pemeriksaan GraphQL** (introspection aktif, batas kedalaman query).
- [x] **Deteksi open S3 bucket / Azure blob** yang direferensikan halaman.
- [x] **Pemeriksaan DNS tambahan**: CAA, DNSSEC, Zone Transfer (AXFR) bila diizinkan.
- [x] **Uji autentikasi dasar**: deteksi formulir login tanpa rate limit/lockout (tanpa brute force).

## Teknis & infrastruktur

- [x] **Worker terpisah** (mis. RQ/Celery/arq) agar scan berat tidak memakai thread proses web.
- [x] **Antrean scan** dengan prioritas dan batas konkurensi global yang dapat dikonfigurasi.
- [x] **Migrasi skema** (Alembic atau migrasi ringan buatan sendiri) dengan versi skema tersimpan.
- [x] **Mode headless CLI** (`python -m app.cli scan <url>`) untuk otomasi di CI.
- [x] **REST API lengkap** dengan kunci API per pengguna dan pembatasan laju.
- [x] **Dukungan PostgreSQL** sebagai alternatif SQLite untuk pemakaian tim (adaptor `DATABASE_URL`, `app/db_compat.py`; fitur khusus SQLite seperti backup VACUUM perlu penyesuaian).
- [x] **Build Tailwind terkompilasi** (menghapus Play CDN) untuk produksi dan ukuran halaman lebih kecil.
- [x] **Docker & docker-compose** beserta contoh konfigurasi reverse proxy TLS.
- [x] **Backup & restore database** lewat antarmuka.
- [x] **Retensi data**: pembersihan otomatis scan lama sesuai kebijakan.

## UI/UX

- [x] **Mode terang/gelap** dengan preferensi tersimpan (localStorage + cookie, default mengikuti sistem).
- [x] **Papan kanban temuan** (drag-and-drop status) selain tabel saat ini.
- [x] **Grafik tambahan**: heatmap temuan per kategori × waktu, dan tren per website.
- [x] **Bookmark/pin website** favorit di halaman daftar.
- [x] **Ekspor CSV/JSON** untuk daftar temuan.
- [x] **Papan pemantauan langsung** untuk semua scan yang berjalan sekaligus.
- [x] **Penyorotan sintaks** pada tampilan bukti dan detail JSON.

## Kualitas

- [x] **Perluas cakupan tes** ke setiap modul check dengan fixture respons HTTP tiruan.
- [x] **Uji beban ringan** untuk memastikan progres scan tetap akurat pada banyak target.
- [x] **Linting & format** (ruff + black) dan pre-commit hook.
- [x] **Pipeline CI** (GitHub Actions) menjalankan pytest dan pemeriksaan lint.
- [x] **Uji aksesibilitas** (kontras warna, navigasi keyboard, label ARIA).

## Sudah selesai

- [x] Dashboard dengan grafik tren, distribusi temuan, status pemeriksaan, dan radar kategori.
- [x] Menu Websites dengan tombol tambah, aksi Detail/Config, serta ikon loading saat scan berjalan.
- [x] 21 pemeriksaan lintas kategori (recon, headers, exposure, web, infra, network).
- [x] Pemindaian background dengan progres dan log realtime.
- [x] Penyimpanan SQLite, laporan Markdown, dan filter temuan.
- [x] Login admin, proteksi CSRF, dan halaman ganti password.
- [x] Data demo, tes otomatis, README, CHANGELOG, dan halaman daftar check.
- [x] Identitas Aegira: logo SVG, favicon lengkap, serta tema terang/gelap di halaman Pengaturan.
- [x] Mode watch (`run.py --watch`) beserta panduan di README.
- [x] Mesin i18n dengan English (default) & Bahasa Indonesia, termasuk lokalisasi hasil scan.
- [x] **Crawler BFS** dengan batas kedalaman/jumlah URL (origin sama) untuk perluasan cakupan.
- [x] **Mesin injeksi mendalam**: XSS kontekstual, SQLi error/boolean/time, SSTI, command injection, LFI, CRLF.
- [x] **Scan terautentikasi** via `auth_cookie` & `auth_headers` per website (dipakai crawler & semua check).
