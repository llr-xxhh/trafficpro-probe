# -*- coding: utf-8 -*-
"""用 WScript.Shell COM 在桌面重建 TrafficPro.lnk（pywin32）。"""
import os
import win32com.client

PROJ = r"C:\Users\wo\Desktop\项目\TrafficPro"
desk = None
for base in (os.path.expanduser("~"), os.path.join(os.path.expanduser("~"), "OneDrive")):
    for sub in ("Desktop", "桌面"):
        p = os.path.join(base, sub)
        if os.path.isdir(p) and desk is None:
            desk = p
print("桌面:", desk)

ws = win32com.client.Dispatch("WScript.Shell")
lnk_path = os.path.join(PROJ, "TrafficPro.lnk")
lnk = ws.CreateShortcut(lnk_path)
lnk.TargetPath = os.path.join(PROJ, "start_web.bat")
lnk.WorkingDirectory = PROJ
lnk.IconLocation = os.path.join(PROJ, "TrafficPro.ico") + ",0"
lnk.Description = "TrafficPro"
lnk.Save()
print("项目内生成:", lnk_path, "| 存在:", os.path.exists(lnk_path), "|",
      os.path.getsize(lnk_path) if os.path.exists(lnk_path) else 0, "B")

# 搬到桌面（普通文件写入）
desk = None
for base in (os.path.expanduser("~"), os.path.join(os.path.expanduser("~"), "OneDrive")):
    for sub in ("Desktop", "桌面"):
        p = os.path.join(base, sub)
        if os.path.isdir(p) and desk is None:
            desk = p
import shutil
final = os.path.join(desk, "TrafficPro.lnk")
shutil.copyfile(lnk_path, final)
print("已复制到桌面:", final, "| 存在:", os.path.exists(final), "|", os.path.getsize(final), "B")

old = os.path.join(desk, "TrafficPro.url")
if os.path.exists(old):
    os.remove(old)
    print("旧 TrafficPro.url 已删除")
