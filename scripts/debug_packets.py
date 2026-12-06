# -*- coding: utf-8 -*-
"""无头浏览器复现：打开页面 -> 点数据包 -> 截图 + 控制台错误"""
from playwright.sync_api import sync_playwright

errors = []
with sync_playwright() as pw:
    b = pw.chromium.launch()
    pg = b.new_page(viewport={"width": 1280, "height": 800})
    pg.on("console", lambda m: errors.append(f"[{m.type}] {m.text}") if m.type in ("error", "warning") else None)
    pg.on("pageerror", lambda e: errors.append(f"[pageerror] {e}"))
    pg.goto("http://127.0.0.1:5002/", wait_until="networkidle")
    pg.click("text=数据包")
    pg.wait_for_timeout(2500)
    pg.screenshot(path="data/debug_packets.png")
    # 面板内容诊断
    info = pg.evaluate("""() => {
        const p = document.getElementById('panel-packets');
        const rows = document.getElementById('pk-rows');
        const msg = document.getElementById('pk-msg');
        return {
            panelClass: p ? p.className : 'NO PANEL',
            panelVisible: p ? getComputedStyle(p).display : '-',
            rowCount: rows ? rows.children.length : -1,
            firstRow: rows && rows.firstElementChild ? rows.firstElementChild.textContent.slice(0,80) : '-',
            msg: msg ? msg.textContent : '-',
            mainHTML_len: document.querySelector('.main') ? document.querySelector('.main').innerHTML.length : -1
        };
    }""")
    print("诊断:", info)
    b.close()

print("控制台错误:", errors if errors else "无")
