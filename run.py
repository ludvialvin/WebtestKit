#!/usr/bin/env python3
"""Entrypoint Aegira.

Contoh:
    python run.py                              # http://127.0.0.1:5000
    python run.py --port 8080                  # port kustom
    python run.py --host 0.0.0.0               # dengarkan semua interface
    python run.py --debug --watch              # develop: auto-reload
    python run.py --debug --watch --open-browser
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import bootstrap_db, create_app  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Aegira — dashboard pentest web")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"), help="Host bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 5000)), help="Port (default 5000)")
    parser.add_argument("--debug", action="store_true", help="Aktifkan mode debug Flask")
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Pantau perubahan file dan muat ulang otomatis (mengaktifkan debug + reloader)",
    )
    parser.add_argument("--open-browser", action="store_true", help="Buka dashboard di peramban setelah server siap")
    parser.add_argument("--reset-db", action="store_true", help="Hapus database sebelum start (destruktif)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    app = create_app()

    # --watch mengaktifkan mode pengembangan sekaligus reloader otomatis.
    debug = args.debug or args.watch
    reloader = args.watch

    if args.reset_db:
        db_path = Path(app.config["DATABASE"])
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(db_path) + suffix)
            if candidate.exists():
                candidate.unlink()
        print(f"[i] Database dihapus: {db_path}")

    info = bootstrap_db(app)
    if info["created"]:
        print(f"[i] Akun admin dibuat — username: {info['username']}")
        if info["used_default_password"]:
            print("[!] Password default 'admin123' aktif. Ganti segera dari menu Keamanan Akun.")
    else:
        print("[i] Database siap. Gunakan akun admin yang sudah ada.")

    # Scan yang menggantung dari proses sebelumnya ditandai gagal agar
    # status tidak tersangkut di "running" selamanya.
    # Saat reloader aktif, induk & anak proses sama-sama memanggil ini; aman
    # karena hanya memperbarui baris berstatus running/queued.
    orphans = app.extensions["scan_runner"].mark_orphans()
    if orphans:
        print(f"[i] {orphans} pemindaian yang terhenti ditandai gagal.")

    display_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{display_host}:{args.port}"
    print(f"[i] Dashboard: {url}")
    if reloader:
        print("[i] Watch mode aktif — perubahan kode Python & template langsung diterapkan.")
        print("[i] Tekan Ctrl+C untuk berhenti.")

    if args.open_browser:

        def _open() -> None:
            webbrowser.open(url)

        # Beri jeda agar server siap sebelum peramban membuka halaman.
        threading.Timer(1.2, _open).start()

    if debug:
        app.run(host=args.host, port=args.port, debug=True, use_reloader=reloader)
    else:
        try:
            from waitress import serve

            serve(app, host=args.host, port=args.port, threads=8)
        except ImportError:
            app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
