#!/usr/bin/env python3
"""Bangun ulang favicon & ikon dari app/static/brand/mark.svg.

Prasyarat: playwright (chromium) dan pillow.

    .venv/bin/python scripts/build_icons.py
"""

from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parent.parent
svg = (root / "app/static/brand/mark.svg").read_text(encoding="utf-8")
html = (
    '<!DOCTYPE html><html><head><meta charset="utf-8"><style>*{margin:0;padding:0}'
    "html,body{background:transparent}svg{display:block;width:512px;height:512px}</style></head><body>"
    + svg.replace('viewBox="0 0 64 64"', 'viewBox="0 0 64 64" width="512" height="512"')
    + "</body></html>"
)
src_path = root / "scripts" / "_icon_render.html"
src_path.write_text(html, encoding="utf-8")
src = src_path.as_uri()
out512 = root / "app/static/brand/mark-512.png"
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 512, "height": 512}, device_scale_factor=1)
    pg.goto(src)
    pg.wait_for_timeout(300)
    pg.locator("svg").screenshot(path=str(out512), omit_background=True)
    b.close()
src_path.unlink(missing_ok=True)
img = Image.open(out512).convert("RGBA")
print("512 png:", img.size, img.mode)

# favicon.ico multi-resolusi
sizes = [16, 32, 48, 64]
imgs = [img.resize((s, s), Image.LANCZOS) for s in sizes]
imgs[-1].save(root / "app/static/favicon.ico", format="ICO", sizes=[(s, s) for s in sizes])
print("ico saved")

# apple touch icon 180 & png 192/512 untuk PWA ringan
img.resize((180, 180), Image.LANCZOS).save(root / "app/static/apple-touch-icon.png")
img.resize((192, 192), Image.LANCZOS).save(root / "app/static/icon-192.png")
img.resize((512, 512), Image.LANCZOS).save(root / "app/static/icon-512.png")
print("derived icons saved")

# analisis keterbacaan: cek alpha & kontras area inti pada ukuran 16
small = img.resize((16, 16), Image.LANCZOS)
px = small.load()
alphas = [px[x, y][3] for x in range(16) for y in range(16)]
print("16px alpha min/max:", min(alphas), max(alphas))
# ekstrak luminance huruf putih vs tile biru
whites = []
tiles = []
for x in range(16):
    for y in range(16):
        r, g, bl, a = px[x, y]
        if a < 200:
            continue
        lum = 0.2126 * r + 0.7152 * g + 0.0722 * bl
        (whites if lum > 200 else tiles).append(lum)
print("putih px:", len(whites), "biru px:", len(tiles))
