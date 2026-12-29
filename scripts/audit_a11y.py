#!/usr/bin/env python3
"""Audit aksesibilitas ringan dengan Playwright.

Memeriksa halaman utama pada tema terang & gelap:
- semua tombol/tautan punya nama yang dapat diakses (ARIA/text/title),
- input/select/textarea punya `<label>` atau aria-label,
- kontras teks utama >= 3:1 (WCAG AA untuk teks besar; 4.5 untuk normal),
- navigasi keyboard: fokus berpindah dengan Tab.

Dipakai untuk memverifikasi item TODO "Uji aksesibilitas".

    python scripts/audit_a11y.py http://127.0.0.1:5000
"""

from __future__ import annotations

import sys

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
PAGES = [
    ("login", "/login"),
    ("dashboard", "/"),
    ("websites", "/websites"),
    ("findings", "/findings"),
    ("checks", "/checks"),
    ("settings", "/settings"),
]

AUDIT_JS = r"""
() => {
  const issues = [];
  function visible(el) {
    const s = getComputedStyle(el);
    return s.display !== 'none' && s.visibility !== 'hidden' && el.offsetParent !== null;
  }
  function accessibleName(el) {
    return (el.getAttribute('aria-label') || el.getAttribute('title') || el.textContent || '').trim();
  }
  // Kontrol interaktif tanpa nama
  document.querySelectorAll('button, a[href]').forEach(el => {
    if (!visible(el)) return;
    if (!accessibleName(el) && !el.querySelector('svg[aria-label], img[alt]')) {
      issues.push({type: 'no-name', tag: el.tagName, html: el.outerHTML.slice(0, 80)});
    }
  });
  // Input tanpa label
  document.querySelectorAll('input:not([type=hidden]), select, textarea').forEach(el => {
    if (!visible(el)) return;
    const id = el.id;
    const hasLabel = id && document.querySelector(`label[for="${id}"]`);
    const wrapped = el.closest('label');
    if (!hasLabel && !wrapped && !el.getAttribute('aria-label') && !el.getAttribute('title')) {
      issues.push({type: 'no-label', tag: el.tagName, name: el.name || ''});
    }
  });
  return issues;
}
"""

CONTRAST_JS = r"""
() => {
  function parse(c) { const m = c.match(/[\d.]+/g); if (!m) return null; return m.slice(0,3).map(Number); }
  function lum(rgb) { const [r,g,b] = rgb.map(v => { v/=255; return v<=0.03928 ? v/12.92 : Math.pow((v+0.055)/1.055, 2.4); }); return 0.2126*r+0.7152*g+0.0722*b; }
  const low = [];
  document.querySelectorAll('main *, header *, aside *, footer *').forEach(el => {
    const hasText = [...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim().length > 2);
    if (!hasText) return;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity) === 0) return;
    // Lewati elemen di atas gradien (latar bukan warna solid -> rasio tidak terhitung benar)
    let grad = false, n0 = el;
    while (n0) { if ((getComputedStyle(n0).backgroundImage || '').includes('gradient')) { grad = true; break; } n0 = n0.parentElement; }
    if (grad) return;
    const fg = parse(s.color); if (!fg) return;
    // Komposit latar dari elemen teratas ke akar di atas kanvas putih.
    function parseRgba(c) { const m = c.match(/[\d.]+/g); if (!m) return null; const v = m.map(Number); return {rgb: v.slice(0,3), a: v.length > 3 ? v[3] : 1}; }
    function over(top, bottom) { return {rgb: top.rgb.map((v,i)=>v*top.a + bottom.rgb[i]*(1-top.a)), a: 1}; }
    const chain = []; let n = el;
    while (n) { const b = parseRgba(getComputedStyle(n).backgroundColor); if (b && b.a > 0) chain.push(b); n = n.parentElement; }
    let canvas = {rgb: [255,255,255], a: 1};
    for (let i = chain.length - 1; i >= 0; i--) canvas = over(chain[i], canvas);
    const l1 = lum(fg), l2 = lum(canvas.rgb);
    const ratio = (Math.max(l1,l2)+0.05)/(Math.min(l1,l2)+0.05);
    if (ratio < 3) low.push({ratio: +ratio.toFixed(2), text: el.textContent.trim().slice(0, 40)});
  });
  return low.slice(0, 5);
}
"""


def main() -> int:
    total_issues = 0
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for scheme in ("light", "dark"):
            ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme=scheme)
            page = ctx.new_page()
            page.goto(f"{BASE}/login", wait_until="networkidle")
            if scheme == "light":
                page.fill("#username", "admin")
                page.fill("#password", "admin123")
                page.click("button[type=submit]")
                page.wait_for_url(f"{BASE}/")
            for name, path in PAGES:
                if path == "/login" and scheme == "dark":
                    continue
                page.goto(f"{BASE}{path}", wait_until="networkidle")
                page.wait_for_timeout(400)
                issues = page.evaluate(AUDIT_JS)
                contrast = page.evaluate(CONTRAST_JS)
                if issues or contrast:
                    print(f"[{scheme}] {name}: {len(issues)} isu nama/label, {len(contrast)} kontras rendah")
                    for i in issues[:4]:
                        print("   ", i)
                    for c in contrast[:3]:
                        print("    kontras:", c)
                    total_issues += len(issues) + len(contrast)
            ctx.close()
        # navigasi keyboard: Tab memindahkan fokus
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        page.goto(f"{BASE}/login", wait_until="networkidle")
        page.keyboard.press("Tab")
        focused = page.evaluate("document.activeElement && document.activeElement.id")
        print("tab fokus pertama:", focused)
        if not focused:
            total_issues += 1
        ctx.close()
        browser.close()
    print("total isu aksesibilitas:", total_issues)
    return 0 if total_issues == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
