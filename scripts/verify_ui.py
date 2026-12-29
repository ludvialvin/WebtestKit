#!/usr/bin/env python3
"""Verifikasi UI dengan Playwright dan ambil screenshot.

Prasyarat: aplikasi berjalan di URL yang diberikan dan akun admin sudah ada.
"""

from __future__ import annotations

import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5055"
OUT = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)


def main() -> int:
    errors: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        page = context.new_page()
        page.on(
            "console", lambda msg: errors.append(f"console.{msg.type}: {msg.text}") if msg.type == "error" else None
        )
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))

        page.goto(f"{BASE}/login", wait_until="networkidle")
        page.screenshot(path=str(OUT / "01-login.png"))
        page.fill("#username", "admin")
        page.fill("#password", "admin123")
        page.click("button[type=submit]")
        page.wait_for_url(f"{BASE}/", timeout=10000)
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(1200)
        page.screenshot(path=str(OUT / "02-dashboard.png"), full_page=True)
        print("dashboard title:", page.title())

        page.goto(f"{BASE}/websites", wait_until="networkidle")
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUT / "03-websites.png"), full_page=True)

        page.goto(f"{BASE}/websites/1", wait_until="networkidle")
        page.wait_for_timeout(600)
        page.screenshot(path=str(OUT / "04-website-detail.png"), full_page=True)

        page.goto(f"{BASE}/websites/1/config", wait_until="networkidle")
        page.wait_for_timeout(400)
        page.screenshot(path=str(OUT / "05-website-config.png"), full_page=True)

        page.goto(f"{BASE}/scans/1", wait_until="networkidle")
        page.wait_for_timeout(400)
        page.screenshot(path=str(OUT / "06-scan-detail.png"), full_page=True)

        page.goto(f"{BASE}/findings", wait_until="networkidle")
        page.wait_for_timeout(400)
        page.screenshot(path=str(OUT / "07-findings.png"), full_page=True)

        page.goto(f"{BASE}/checks", wait_until="networkidle")
        page.wait_for_timeout(300)
        page.screenshot(path=str(OUT / "08-checks.png"), full_page=True)

        browser.close()

    if errors:
        print("ERRORS:")
        for e in errors:
            print(" -", e)
        return 1
    print("no console errors; screenshots saved to", OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
