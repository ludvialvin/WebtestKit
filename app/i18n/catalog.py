"""Katalog terjemahan Aegira.

Format datar ``"namespace.kunci": {"en": "...", "id": "..."}`` agar mudah
dicari dan diverifikasi. Teks Inggris menjadi sumber kebenaran (default);
bila sebuah kunci tidak tersedia, kunci itu sendiri dikembalikan sehingga
kekurangan terjemahan terlihat saat pengujian.
"""

from __future__ import annotations

# Bahasa yang didukung dan urutan tampil di pemilih bahasa.
LANGUAGES = [
    ("en", "English", "EN"),
    ("id", "Bahasa Indonesia", "ID"),
]
SUPPORTED_LANGUAGES = [code for code, _, _ in LANGUAGES]
DEFAULT_LANGUAGE = "en"

# Nama bahasa menurut bahasa aktif (untuk pemilih bahasa).
LANGUAGE_NATIVE = {"en": "English", "id": "Bahasa Indonesia"}

CATALOG: dict[str, dict[str, str]] = {
    # ------------------------------------------------------------------ umum
    "app.tagline": {"en": "Security Assessment Platform", "id": "Platform Penilaian Keamanan"},
    "app.version_label": {"en": "Version", "id": "Versi"},
    "app.footer_disclaimer": {
        "en": "Use only on assets you own or have written permission to test.",
        "id": "Gunakan hanya pada aset yang Anda miliki atau memiliki izin pengujian tertulis.",
    },
    "common.save": {"en": "Save", "id": "Simpan"},
    "common.cancel": {"en": "Cancel", "id": "Batal"},
    "common.back": {"en": "Back", "id": "Kembali"},
    "common.delete": {"en": "Delete", "id": "Hapus"},
    "common.detail": {"en": "Detail", "id": "Detail"},
    "common.config": {"en": "Config", "id": "Konfigurasi"},
    "common.apply": {"en": "Apply", "id": "Terapkan"},
    "common.reset": {"en": "Reset", "id": "Reset"},
    "common.all": {"en": "All", "id": "Semua"},
    "common.none": {"en": "None", "id": "Tidak ada"},
    "common.status": {"en": "Status", "id": "Status"},
    "common.score": {"en": "Score", "id": "Skor"},
    "common.grade": {"en": "Grade", "id": "Grade"},
    "common.findings": {"en": "Findings", "id": "Temuan"},
    "common.checks": {"en": "Checks", "id": "Pemeriksaan"},
    "common.time": {"en": "Time", "id": "Waktu"},
    "common.website": {"en": "Website", "id": "Website"},
    "common.severity": {"en": "Severity", "id": "Tingkat"},
    "common.start": {"en": "Start", "id": "Mulai"},
    "common.finish": {"en": "Finish", "id": "Selesai"},
    "common.yes": {"en": "Yes", "id": "Ya"},
    "common.no": {"en": "No", "id": "Tidak"},
    "common.language": {"en": "Language", "id": "Bahasa"},
    "common.theme": {"en": "Theme", "id": "Tema"},
    "common.settings": {"en": "Settings", "id": "Pengaturan"},
    "common.download": {"en": "Download", "id": "Unduh"},
    # ------------------------------------------------------------------ aksi & flash
    "flash.website_added": {"en": "Website '{name}' added.", "id": "Website '{name}' ditambahkan."},
    "flash.config_saved": {"en": "Scan configuration saved.", "id": "Konfigurasi scan disimpan."},
    "flash.scan_running": {
        "en": "A scan is already running for this website.",
        "id": "Pemindaian untuk website ini masih berjalan.",
    },
    "flash.no_active_checks": {
        "en": "No checks are enabled. Configure them first.",
        "id": "Tidak ada pemeriksaan aktif. Atur konfigurasi terlebih dahulu.",
    },
    "flash.scan_started": {
        "en": "Scan #{id} started in the background.",
        "id": "Pemindaian #{id} dimulai di background.",
    },
    "flash.cannot_delete_scanning": {
        "en": "Cannot delete a website while a scan is running.",
        "id": "Tidak dapat menghapus website saat pemindaian berjalan.",
    },
    "flash.website_deleted": {"en": "Website deleted.", "id": "Website dihapus."},
    "flash.pdf_failed": {
        "en": "Failed to generate the PDF report: {error}",
        "id": "Gagal membuat laporan PDF: {error}",
    },
    "flash.language_changed": {
        "en": "Language changed to {language}.",
        "id": "Bahasa diubah ke {language}.",
    },
    "settings.saved": {"en": "Settings saved.", "id": "Pengaturan disimpan."},


    # ------------------------------------------------------------------ navigasi
    "nav.dashboard": {"en": "Dashboard", "id": "Dasbor"},
    "nav.websites": {"en": "Websites", "id": "Website"},
    "nav.findings": {"en": "Findings", "id": "Temuan"},
    "nav.checks": {"en": "Checks", "id": "Pemeriksaan"},
    "nav.settings": {"en": "Settings", "id": "Pengaturan"},
    "nav.signed_in_as": {"en": "Signed in as", "id": "Masuk sebagai"},
    "nav.account": {"en": "Account", "id": "Akun"},
    "nav.logout": {"en": "Sign out", "id": "Keluar"},
    "nav.theme_switch_title": {
        "en": "Switch theme (Light / Dark / Follow system)",
        "id": "Ganti tema (Terang / Gelap / Ikuti sistem)",
    },

    # ------------------------------------------------------------------ tema
    "theme.light": {"en": "Light", "id": "Terang"},
    "theme.dark": {"en": "Dark", "id": "Gelap"},
    "theme.system": {"en": "Follow system", "id": "Ikuti sistem"},
    "theme.short_light": {"en": "Light", "id": "Terang"},
    "theme.short_dark": {"en": "Dark", "id": "Gelap"},
    "theme.short_system": {"en": "System", "id": "Sistem"},
    "theme.default_badge": {"en": "default", "id": "default"},

    # ------------------------------------------------------------------ bahasa
    "lang.english": {"en": "English", "id": "Inggris"},
    "lang.indonesian": {"en": "Indonesian", "id": "Indonesia"},
    "lang.saved_en": {"en": "Language set to English.", "id": "Bahasa diatur ke Inggris."},
    "lang.saved_id": {"en": "Language set to Indonesian.", "id": "Bahasa diatur ke Indonesia."},
    "lang.invalid": {"en": "Unrecognized language option.", "id": "Pilihan bahasa tidak dikenali."},

    # ------------------------------------------------------------------ login
    "login.title": {"en": "Sign in", "id": "Masuk"},
    "login.username": {"en": "Username", "id": "Username"},
    "login.password": {"en": "Password", "id": "Kata sandi"},
    "login.submit": {"en": "Sign in", "id": "Masuk"},
    "login.hint": {
        "en": "The admin account is created automatically the first time the app runs.",
        "id": "Akun admin dibuat otomatis saat aplikasi pertama kali dijalankan.",
    },
    "login.error_invalid": {"en": "Incorrect username or password.", "id": "Username atau password salah."},
    "login.error_session": {
        "en": "Session expired. Please reload the page and try again.",
        "id": "Sesi kedaluwarsa, silakan muat ulang halaman dan coba lagi.",
    },

    # ------------------------------------------------------------------ dasbor
    "dashboard.page_subtitle": {
        "en": "Security testing overview across all websites",
        "id": "Ringkasan pengujian keamanan seluruh website",
    },
    "dashboard.add_website": {"en": "+ Add Website", "id": "+ Tambah Website"},
    "dashboard.stat_websites": {"en": "Registered Websites", "id": "Website Terdaftar"},
    "dashboard.stat_websites_sub": {"en": "Total managed targets", "id": "Total target yang dikelola"},
    "dashboard.stat_scans": {"en": "Completed Scans", "id": "Pemindaian Selesai"},
    "dashboard.stat_scans_sub": {"en": "{count} scans run in total", "id": "{count} total scan dijalankan"},
    "dashboard.stat_risk": {"en": "Risk Findings", "id": "Temuan Berisiko"},
    "dashboard.stat_risk_sub": {
        "en": "From the latest scan of each website",
        "id": "Dari scan terakhir tiap website",
    },
    "dashboard.stat_score": {"en": "Average Score", "id": "Skor Rata-rata"},
    "dashboard.running_banner": {
        "en": "{count} scan(s) running in the background.",
        "id": "{count} pemindaian sedang berjalan di background.",
    },
    "dashboard.view": {"en": "View", "id": "Lihat"},
    "dashboard.trend_title": {"en": "Security Score Trend", "id": "Tren Skor Keamanan"},
    "dashboard.trend_sub": {"en": "Last 14 completed scans", "id": "14 pemindaian selesai terakhir"},
    "dashboard.score_range": {"en": "score 0–100", "id": "skor 0–100"},
    "dashboard.severity_title": {"en": "Findings Distribution", "id": "Distribusi Temuan"},
    "dashboard.severity_sub": {
        "en": "Based on the latest scan of each website",
        "id": "Berdasarkan scan terakhir tiap website",
    },
    "dashboard.check_status_title": {"en": "Check Status", "id": "Status Pemeriksaan"},
    "dashboard.check_status_sub": {
        "en": "Aggregate of all checks in the latest scans",
        "id": "Agregat seluruh check pada scan terakhir",
    },
    "dashboard.category_title": {"en": "Score per Category", "id": "Skor per Kategori"},
    "dashboard.category_sub": {
        "en": "Average score of each check category",
        "id": "Rata-rata skor tiap kategori pemeriksaan",
    },
    "dashboard.risk_sites": {"en": "Highest-Risk Websites", "id": "Website Paling Berisiko"},
    "dashboard.all_websites": {"en": "All websites →", "id": "Semua website →"},
    "dashboard.no_risk_findings": {"en": "No risky findings", "id": "Tidak ada temuan berisiko"},
    "dashboard.no_websites": {"en": "No websites yet.", "id": "Belum ada website."},
    "dashboard.add_now": {"en": "Add one now", "id": "Tambahkan sekarang"},
    "dashboard.recent_scans": {"en": "Recent Scans", "id": "Pemindaian Terbaru"},
    "dashboard.no_scans": {"en": "No scans have been run yet.", "id": "Belum ada pemindaian dijalankan."},
    "dashboard.not_scanned": {"en": "Not scanned", "id": "Belum discan"},

    # ------------------------------------------------------------------ website
    "websites.page_subtitle": {
        "en": "Targets that have been or are being tested",
        "id": "Daftar target yang telah dan sedang diuji",
    },
    "websites.count": {"en": "{count} website(s)", "id": "{count} website"},
    "websites.scanning": {"en": "scanning", "id": "sedang dipindai"},
    "websites.search_placeholder": {"en": "Search name or URL…", "id": "Cari nama atau URL…"},
    "websites.scanning_badge": {"en": "Scanning", "id": "Memindai"},
    "websites.preparing": {"en": "Preparing…", "id": "Menyiapkan…"},
    "websites.risky_findings": {"en": "{count} risky findings", "id": "{count} temuan berisiko"},
    "websites.no_risk": {"en": "No risk", "id": "Tidak ada risiko"},
    "websites.last_scan": {"en": "Last scan: {time}", "id": "Scan terakhir: {time}"},
    "websites.run_scan": {"en": "Run scan", "id": "Jalankan scan"},
    "websites.scan_running_title": {"en": "A scan is already running", "id": "Pemindaian sedang berjalan"},
    "websites.empty_title": {"en": "No websites yet", "id": "Belum ada website"},
    "websites.empty_body": {
        "en": "Add your first target to start running background security scans.",
        "id": "Tambahkan target pertama Anda untuk mulai menjalankan pemindaian keamanan di background.",
    },
    "websites.search_empty": {
        "en": "No websites match your search.",
        "id": "Tidak ada website yang cocok dengan pencarian.",
    },

    # ------------------------------------------------------------------ form tambah
    "form.page_subtitle": {"en": "Register a new target to test", "id": "Daftarkan target baru untuk diuji"},
    "form.back_to_list": {"en": "Back to website list", "id": "Kembali ke daftar website"},
    "form.target_info": {"en": "Target Information", "id": "Informasi Target"},
    "form.target_info_hint": {
        "en": "Make sure you are authorized to test this target.",
        "id": "Pastikan Anda memiliki izin pengujian terhadap target ini.",
    },
    "form.name": {"en": "Website Name", "id": "Nama Website"},
    "form.name_placeholder": {
        "en": "e.g. Main Site (optional, defaults to host)",
        "id": "Contoh: Situs Utama (opsional, otomatis dari host)",
    },
    "form.url": {"en": "URL", "id": "URL"},
    "form.url_hint": {
        "en": "The https:// scheme is added automatically when omitted.",
        "id": "Skema https:// ditambahkan otomatis bila tidak ditulis.",
    },
    "form.notes": {"en": "Notes / Scope", "id": "Catatan / Ruang Lingkup"},
    "form.notes_placeholder": {
        "en": "Authorization number, contact person, excluded areas…",
        "id": "Nomor izin, kontak PIC, area yang dikecualikan…",
    },
    "form.authorization": {
        "en": "I confirm I own this target or have written permission to test it.",
        "id": "Saya menyatakan berwenang atau memiliki izin tertulis untuk menguji target ini.",
    },
    "form.save_continue": {"en": "Save & Continue", "id": "Simpan & Lanjut"},
    "form.duplicate": {
        "en": "A website with that URL is already registered.",
        "id": "Website dengan URL tersebut sudah terdaftar.",
    },
    "form.added": {"en": "Website '{name}' added.", "id": "Website '{name}' ditambahkan."},

    # ------------------------------------------------------------------ detail website
    "detail.last_score": {"en": "Latest score", "id": "Skor terakhir"},
    "detail.no_result": {"en": "No results yet", "id": "Belum ada hasil"},
    "detail.host": {"en": "Host", "id": "Host"},
    "detail.registered": {"en": "Registered", "id": "Terdaftar"},
    "detail.last_scan": {"en": "Last scan", "id": "Scan terakhir"},
    "detail.total_scans": {"en": "Total scans", "id": "Total scan"},
    "detail.notes": {"en": "Notes", "id": "Catatan"},
    "detail.delete_website": {"en": "Delete Website", "id": "Hapus Website"},
    "detail.delete_confirm": {
        "en": "Delete {name} along with all scan history? This cannot be undone.",
        "id": "Hapus {name} beserta seluruh riwayat scan? Tindakan ini tidak dapat dibatalkan.",
    },
    "detail.scan_running": {"en": "Scanning", "id": "Memindai"},
    "detail.run_scan": {"en": "▶ Run Scan", "id": "▶ Jalankan Scan"},
    "detail.live_title": {"en": "Scan running · #{id}", "id": "Pemindaian berjalan · #{id}"},
    "detail.preparing_checks": {"en": "Preparing checks…", "id": "Menyiapkan pemeriksaan…"},
    "detail.checks_done": {"en": "checks done", "id": "check selesai"},
    "detail.total_checks": {"en": "total checks", "id": "total check"},
    "detail.findings_lower": {"en": "findings", "id": "temuan"},
    "detail.live_log": {"en": "View live log", "id": "Lihat log langsung"},
    "detail.loading": {"en": "loading…", "id": "memuat…"},
    "detail.result_title": {"en": "Scan #{id} Results", "id": "Hasil Scan #{id}"},
    "detail.result_meta": {
        "en": "{time} · {checks} checks, {findings} findings",
        "id": "{time} · {checks} check, {findings} temuan",
    },
    "detail.full_detail": {"en": "Full details", "id": "Detail lengkap"},
    "detail.download_report": {"en": "↓ Report .md", "id": "↓ Laporan .md"},
    "detail.checks_section": {"en": "Checks", "id": "Pemeriksaan"},
    "detail.latest_findings": {"en": "Latest Findings", "id": "Temuan Terbaru"},
    "detail.all_findings": {"en": "All findings →", "id": "Semua temuan →"},
    "detail.no_findings_last": {
        "en": "No findings in the latest scan.",
        "id": "Tidak ada temuan pada scan terakhir.",
    },
    "detail.no_scan_yet": {"en": "No scan results yet", "id": "Belum ada hasil scan"},
    "detail.no_scan_hint": {
        "en": "Run the first scan, or choose which checks to run in Config.",
        "id": "Jalankan pemeriksaan pertama, atau atur dulu pemeriksaan mana yang ingin dijalankan pada menu Config.",
    },
    "detail.first_scan": {"en": "▶ Run First Scan", "id": "▶ Jalankan Scan Pertama"},
    "detail.history": {"en": "Scan History", "id": "Riwayat Pemindaian"},
    "detail.no_history": {"en": "No history yet.", "id": "Belum ada riwayat."},
    "detail.view": {"en": "View", "id": "Lihat"},
    "detail.duration": {"en": "Progress", "id": "Progres"},

    # ------------------------------------------------------------------ konfigurasi
    "config.page_title": {"en": "Scan Configuration", "id": "Konfigurasi Scan"},
    "config.back": {"en": "Back to website detail", "id": "Kembali ke detail website"},
    "config.general": {"en": "General Parameters", "id": "Parameter Umum"},
    "config.timeout": {"en": "Timeout per request (seconds)", "id": "Timeout per request (detik)"},
    "config.max_requests": {"en": "Maximum requests per scan", "id": "Maksimum request per scan"},
    "config.user_agent": {"en": "User-Agent", "id": "User-Agent"},
    "config.ports": {"en": "Port list (comma separated)", "id": "Daftar port (pisahkan dengan koma)"},
    "config.ports_hint": {"en": "Up to 60 ports are scanned per scan.", "id": "Maksimum 60 port dipindai per scan."},
    "config.extra_paths": {
        "en": "Extra paths for sensitive file tests (one per line)",
        "id": "Path tambahan untuk uji file sensitif (satu per baris)",
    },
    "config.verify_tls": {
        "en": "Verify TLS certificates on requests (disable for targets with self-signed certificates)",
        "id": "Verifikasi sertifikat TLS saat request (matikan untuk target dengan sertifikat self-signed)",
    },
    "config.checks_title": {"en": "Checks", "id": "Pemeriksaan"},
    "config.checks_hint": {
        "en": "Choose which checks to run for this website.",
        "id": "Pilih check yang akan dijalankan untuk website ini.",
    },
    "config.select_all": {"en": "Select all", "id": "Pilih semua"},
    "config.select_none": {"en": "Clear all", "id": "Kosongkan"},
    "config.weight": {"en": "weight", "id": "bobot"},
    "config.save": {"en": "Save Configuration", "id": "Simpan Konfigurasi"},
    "config.saved": {"en": "Scan configuration saved.", "id": "Konfigurasi scan disimpan."},
    "config.need_one": {"en": "Select at least one check.", "id": "Pilih minimal satu pemeriksaan."},
    "config.selected_count": {
        "en": "{on} of {total} checks selected",
        "id": "{on} dari {total} pemeriksaan dipilih",
    },

    # ------------------------------------------------------------------ scan detail
    "scan.page_title": {"en": "Scan #{id} Results", "id": "Hasil Scan #{id}"},
    "scan.back_website": {"en": "← Website", "id": "← Website"},
    "scan.download_pdf": {"en": "Download PDF", "id": "Unduh PDF"},
    "scan.markdown": {"en": "↓ Markdown", "id": "↓ Markdown"},
    "scan.info": {"en": "Scan Information", "id": "Informasi Pemindaian"},
    "scan.checks_section": {"en": "Checks ({count})", "id": "Pemeriksaan ({count})"},
    "scan.findings_section": {"en": "Findings ({count})", "id": "Temuan ({count})"},
    "scan.no_checks": {"en": "No checks stored yet.", "id": "Belum ada check tersimpan."},
    "scan.no_findings": {"en": "No findings in this scan.", "id": "Tidak ada temuan pada scan ini."},
    "scan.description": {"en": "Description", "id": "Deskripsi"},
    "scan.evidence": {"en": "Evidence", "id": "Bukti"},
    "scan.recommendation": {"en": "Recommendation", "id": "Rekomendasi"},
    "scan.location": {"en": "Location", "id": "Lokasi"},
    "scan.log_title": {"en": "Scan Log", "id": "Log Pemindaian"},
    "scan.waiting": {"en": "waiting…", "id": "menunggu…"},
    "scan.running": {"en": "Running", "id": "Berjalan"},

    # ------------------------------------------------------------------ temuan
    "findings.page_subtitle": {
        "en": "All findings across every website",
        "id": "Kumpulan temuan dari seluruh website",
    },
    "findings.level": {"en": "Severity", "id": "Tingkat"},
    "findings.website": {"en": "Website", "id": "Website"},
    "findings.latest_only": {"en": "Latest scan only", "id": "Hanya scan terakhir"},
    "findings.shown": {"en": "{count} findings shown (max 300)", "id": "{count} temuan ditampilkan (maks. 300)"},
    "findings.show_evidence": {"en": "Show evidence", "id": "Lihat bukti"},
    "findings.empty": {
        "en": "No findings match the filter.",
        "id": "Tidak ada temuan yang cocok dengan filter.",
    },
    "findings.save_status": {"en": "Save", "id": "Simpan"},
    "findings.status_updated": {"en": "Finding status updated.", "id": "Status temuan diperbarui."},

    # ------------------------------------------------------------------ daftar check
    "checks.page_subtitle": {
        "en": "{count} check modules available",
        "id": "{count} modul pemeriksaan yang tersedia",
    },
    "checks.default_on": {"en": "enabled by default", "id": "aktif default"},
    "checks.default_off": {"en": "disabled by default", "id": "nonaktif default"},
    "checks.ethics_title": {"en": "Testing ethics:", "id": "Etika pengujian:"},
    "checks.ethics_body": {
        "en": "every check runs non-destructively and only against targets you register yourself. Make sure you have written permission before testing systems owned by others.",
        "id": "seluruh check dijalankan secara non-destruktif dan hanya pada target yang Anda daftarkan sendiri. Pastikan Anda memiliki izin tertulis sebelum menguji sistem milik pihak lain.",
    },

    # ------------------------------------------------------------------ pengaturan
    "settings.page_subtitle": {
        "en": "Display preferences and application information",
        "id": "Preferensi tampilan dan informasi aplikasi",
    },
    "settings.appearance": {"en": "Appearance", "id": "Tampilan"},
    "settings.theme_title": {"en": "Display Theme", "id": "Tema Tampilan"},
    "settings.theme_hint": {
        "en": "Your choice is stored in this browser. Follow system is the default and switches automatically when the device changes mode.",
        "id": "Pilihan disimpan di peramban ini. Mode Ikuti sistem adalah default dan akan menyesuaikan diri saat perangkat berganti mode.",
    },
    "settings.active": {"en": "Active", "id": "Aktif"},
    "settings.theme_light_desc": {
        "en": "Bright interface for well-lit environments",
        "id": "Antarmuka cerah untuk pemakaian di ruangan terang",
    },
    "settings.theme_dark_desc": {
        "en": "Comfortable in low light, easier on OLED battery",
        "id": "Nyaman untuk ruangan minim cahaya, hemat baterai OLED",
    },
    "settings.theme_system_desc": {
        "en": "Automatically follows your device setting",
        "id": "Otomatis menyesuaikan pengaturan perangkat Anda",
    },
    "settings.selected": {"en": "Selected", "id": "Dipilih"},
    "settings.preview": {"en": "Preview", "id": "Pratinjau"},
    "settings.preview_hint": {"en": "changes apply instantly", "id": "perubahan langsung terlihat"},
    "settings.preview_pass": {"en": "Sample check card — pass", "id": "Contoh kartu pemeriksaan — lulus"},
    "settings.preview_warn": {"en": "Sample check card — warning", "id": "Contoh kartu pemeriksaan — peringatan"},
    "settings.preview_fail": {"en": "Sample check card — fail", "id": "Contoh kartu pemeriksaan — gagal"},
    "settings.save_hint": {
        "en": "Save so the same theme applies on every page.",
        "id": "Simpan agar tema yang sama dipakai di semua halaman.",
    },
    "settings.restore_default": {"en": "Restore default", "id": "Kembalikan ke default"},
    "settings.save_theme": {"en": "Save Theme", "id": "Simpan Tema"},
    "settings.language_title": {"en": "Language", "id": "Bahasa"},
    "settings.language_hint": {
        "en": "Choose the interface language. English is the default.",
        "id": "Pilih bahasa antarmuka. Bahasa Inggris adalah default.",
    },
    "settings.save_language": {"en": "Save Language", "id": "Simpan Bahasa"},
    "settings.about": {"en": "About", "id": "Tentang"},
    "settings.registered_websites": {"en": "Registered websites", "id": "Website terdaftar"},
    "settings.total_scans": {"en": "Total scans", "id": "Total pemindaian"},
    "settings.check_count": {"en": "Number of checks", "id": "Jumlah check"},
    "settings.account": {"en": "Account", "id": "Akun"},
    "settings.account_hint": {"en": "Signed in as", "id": "Masuk sebagai"},
    "settings.change_password": {"en": "Change password", "id": "Ubah password"},
    "settings.theme_saved_light": {"en": "Theme set to light.", "id": "Tema diatur ke terang."},
    "settings.theme_saved_dark": {"en": "Theme set to dark.", "id": "Tema diatur ke gelap."},
    "settings.theme_saved_system": {
        "en": "Theme follows the system setting.",
        "id": "Tema mengikuti pengaturan sistem.",
    },
    "settings.theme_invalid": {"en": "Unrecognized theme option.", "id": "Pilihan tema tidak dikenali."},

    # ------------------------------------------------------------------ password
    "password.page_subtitle": {"en": "Change the password for {{username}}", "id": "Ubah password akun {{username}}"},
    "password.warning": {
        "en": "You are still using the default password. Change it now to secure the admin account.",
        "id": "Anda masih memakai password default. Segera ganti password untuk mengamankan akun admin.",
    },
    "password.current": {"en": "Current password", "id": "Password saat ini"},
    "password.new": {"en": "New password", "id": "Password baru"},
    "password.hint": {"en": "At least 8 characters.", "id": "Minimal 8 karakter."},
    "password.confirm": {"en": "Confirm new password", "id": "Konfirmasi password baru"},
    "password.save": {"en": "Save Password", "id": "Simpan Password"},
    "password.error_current": {"en": "Current password is incorrect.", "id": "Password saat ini salah."},
    "password.error_length": {"en": "New password must be at least 8 characters.", "id": "Password baru minimal 8 karakter."},
    "password.error_mismatch": {"en": "Password confirmation does not match.", "id": "Konfirmasi password tidak cocok."},
    "password.error_csrf": {"en": "Invalid CSRF token.", "id": "CSRF token tidak valid."},
    "password.success": {"en": "Password changed successfully.", "id": "Password berhasil diubah."},
    "password.logged_out": {"en": "You have been signed out.", "id": "Anda telah keluar."},

    # ------------------------------------------------------------------ error
    "error.404": {"en": "Page not found", "id": "Halaman tidak ditemukan"},
    "error.500": {"en": "An error occurred on the server", "id": "Terjadi kesalahan pada server"},
    "error.back_dashboard": {"en": "Back to Dashboard", "id": "Kembali ke Dasbor"},

    # ------------------------------------------------------------------ label status
    "severity.critical": {"en": "Critical", "id": "Kritis"},
    "severity.high": {"en": "High", "id": "Tinggi"},
    "severity.medium": {"en": "Medium", "id": "Sedang"},
    "severity.low": {"en": "Low", "id": "Rendah"},
    "severity.info": {"en": "Info", "id": "Info"},

    "check_status.pass": {"en": "Pass", "id": "Lulus"},
    "check_status.warn": {"en": "Warning", "id": "Peringatan"},
    "check_status.fail": {"en": "Fail", "id": "Gagal"},
    "check_status.info": {"en": "Info", "id": "Info"},
    "check_status.error": {"en": "Error", "id": "Error"},

    "scan_status.queued": {"en": "Queued", "id": "Antre"},
    "scan_status.running": {"en": "Running", "id": "Berjalan"},
    "scan_status.done": {"en": "Completed", "id": "Selesai"},
    "scan_status.failed": {"en": "Failed", "id": "Gagal"},

    "finding_status.open": {"en": "Open", "id": "Terbuka"},
    "finding_status.confirmed": {"en": "Confirmed", "id": "Terkonfirmasi"},
    "finding_status.false_positive": {"en": "False positive", "id": "Positif palsu"},
    "finding_status.fixed": {"en": "Fixed", "id": "Sudah diperbaiki"},

    "confidence.high": {"en": "High confidence", "id": "Yakin tinggi"},
    "confidence.medium": {"en": "Medium confidence", "id": "Yakin sedang"},
    "confidence.low": {"en": "Low confidence", "id": "Yakin rendah"},

    "grade.A": {"en": "Excellent", "id": "Sangat Baik"},
    "grade.B": {"en": "Good", "id": "Baik"},
    "grade.C": {"en": "Fair", "id": "Cukup"},
    "grade.D": {"en": "Poor", "id": "Kurang"},
    "grade.E": {"en": "Bad", "id": "Buruk"},
    "grade.F": {"en": "Very Bad", "id": "Sangat Buruk"},

    "category.recon": {"en": "Recon", "id": "Recon Dasar"},
    "category.headers": {"en": "Headers & Cookies", "id": "Header & Cookie"},
    "category.exposure": {"en": "Data Exposure", "id": "Paparan Data"},
    "category.web": {"en": "Web Testing", "id": "Uji Web"},
    "category.infra": {"en": "DNS & TLS", "id": "DNS & TLS"},
    "category.network": {"en": "Network & Ports", "id": "Jaringan & Port"},
    "category.recon_desc": {
        "en": "Connectivity, HTTPS redirect, fingerprinting, robots/security.txt",
        "id": "Konektivitas, redirect HTTPS, fingerprint, robots/security.txt",
    },
    "category.headers_desc": {
        "en": "Security headers, cookies, CORS, HTTP methods, mixed content",
        "id": "Header keamanan, cookie, CORS, metode HTTP, mixed content",
    },
    "category.exposure_desc": {
        "en": "Sensitive files, open directories, admin panels",
        "id": "File sensitif, direktori terbuka, panel admin",
    },
    "category.web_desc": {
        "en": "Reflected XSS, error-based SQLi, open redirect, CSRF",
        "id": "XSS reflected, SQLi error-based, open redirect, CSRF",
    },
    "category.infra_desc": {
        "en": "TLS certificates, DNS, SPF, DMARC",
        "id": "Sertifikat TLS, DNS, SPF, DMARC",
    },
    "category.network_desc": {
        "en": "Open ports, subdomain enumeration",
        "id": "Port terbuka, enumerasi subdomain",
    },
}
