# -*- coding: utf-8 -*-
"""桌面外壳：本地起 Flask，再用 pywebview 开一个原生窗口（无地址栏）。

为什么单独一个 launcher 而不是改 app.py：
- app.py 同时被浏览器模式和便携版使用，保持它能独立跑（python webapp/app.py）。
- 这里只负责：选端口 → 起服务 → 开窗口 → 关窗口时停服务 → 单实例。

WebView2：Win10 IoT LTSC 默认没有运行时，检测不到就退回默认浏览器，
并在窗口里给出提示，不会白屏。
"""
import ctypes
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "webapp"))

TITLE = "TrafficPro-H探针版 · 流量分析专项平台"
ICON = ROOT / "TrafficPro.ico"
MUTEX = "TrafficPro_HProbe_SingleInstance"   # 与加强/便携版隔离，可同机并行


def single_instance() -> bool:
    """返回 True 表示已有一个实例在跑（并把它拉到前台）。"""
    k32 = ctypes.windll.kernel32
    h = k32.CreateMutexW(None, False, MUTEX)
    if k32.GetLastError() == 183:          # ERROR_ALREADY_EXISTS
        u32 = ctypes.windll.user32
        hwnd = u32.FindWindowW(None, TITLE)
        if hwnd:
            u32.ShowWindow(hwnd, 9)        # SW_RESTORE
            u32.SetForegroundWindow(hwnd)
        return True
    return False


def pick_port() -> int:
    for p in range(5002, 5040):
        s = socket.socket()
        try:
            s.bind(("0.0.0.0", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def has_webview2() -> bool:
    import winreg
    key = r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
            ver, _ = winreg.QueryValueEx(k, "pv")
            return bool(ver) and ver != "0.0.0.0"
    except OSError:
        return False


def set_icon():
    """pywebview 的 icon= 在 Windows 不生效，窗口建好后自己塞 WM_SETICON。

    以前 cx=cy=0 取的是 ico 里第一张图（16×16），小图标和大图标都用它，
    任务栏把 16×16 放大到 48×48，看起来就是糊的。现在小图标取 32×32、大图标取 256×256，
    由 Windows 自己缩小，缩放比 150% 下也清楚。
    """
    try:
        u32 = ctypes.windll.user32
        u32.FindWindowW.restype = ctypes.c_void_p
        u32.FindWindowW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
        u32.LoadImageW.restype = ctypes.c_void_p
        u32.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint,
                                   ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        u32.SendMessageW.restype = ctypes.c_void_p
        u32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        LR_LOADFROMFILE = 0x10
        for _ in range(40):
            hwnd = u32.FindWindowW(None, TITLE)
            if hwnd:
                small = u32.LoadImageW(None, str(ICON), 1, 32, 32, LR_LOADFROMFILE)
                big = u32.LoadImageW(None, str(ICON), 1, 256, 256, LR_LOADFROMFILE)
                if small:
                    u32.SendMessageW(hwnd, 0x80, 0, small)   # WM_SETICON, ICON_SMALL
                if big:
                    u32.SendMessageW(hwnd, 0x80, 1, big)     # WM_SETICON, ICON_BIG
                return
            time.sleep(0.05)
    except Exception:
        pass


def main():
    if single_instance():
        return

    from werkzeug.serving import make_server
    import app as web_app

    port = pick_port()
    # 监听所有网卡: 其他电脑上的探针要主动连进来 (网页界面仍只限本机, 见 probe_center.RemoteProbeOnly)
    srv = make_server("0.0.0.0", port, web_app.app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}"

    if not has_webview2():
        webbrowser.open(url)
        ctypes.windll.user32.MessageBoxW(
            None, "未检测到 WebView2 运行时，已用默认浏览器打开。\n"
                  "想要独立窗口，请安装 Microsoft Edge WebView2 Runtime。", TITLE, 0x40)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        srv.shutdown()
        return

    import webview
    webview.create_window(TITLE, url, width=1520, height=960, min_size=(1200, 760))
    try:
        webview.start(func=set_icon)
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
