# -*- coding: utf-8 -*-
"""手工构造 Shell Link (.lnk) 二进制（MS-SHLLINK 规范），免 COM。v2

v2 修正（对照桌面正常 .lnk 解剖结果）：
- VolumeIDSize 必须与实际字节数一致（空卷标 = 16头 + 1 null = 0x11），v1 写 0x14 导致解析错位
- 增加 HasRelativePath 串（相对 lnk 所在目录），给解析器第二条定位线索
- StringData 顺序严格按规范：RELATIVE_PATH(0x8) -> WORKING_DIR(0x10) -> ICON_LOCATION(0x40)
"""
import struct
import os

PROJ = r"C:\Users\wo\Desktop\项目\TrafficPro"
TARGET = os.path.join(PROJ, "start_web.bat")
WORKDIR = PROJ + "\\"
ICON = os.path.join(PROJ, "TrafficPro.ico")
# 相对桌面（lnk 所在目录）的路径
REL = os.path.join("项目", "TrafficPro", "start_web.bat")

OUT = os.path.join(os.path.expanduser("~"), "Desktop", "TrafficPro.lnk")
for alt in (os.path.join(os.path.expanduser("~"), "OneDrive", "Desktop"),
            os.path.join(os.path.expanduser("~"), "OneDrive", "桌面")):
    if os.path.isdir(alt):
        OUT = os.path.join(alt, "TrafficPro.lnk")
        break


def ansi(s: str) -> bytes:
    return s.encode("gbk") + b"\x00"


def sdata(s: str) -> bytes:
    raw = ansi(s)
    return struct.pack("<H", len(raw)) + raw


# ---- Header (76B) ----
LINK_FLAGS = (0x00000001  # HasLinkInfo
              | 0x00000008  # HasRelativePath
              | 0x00000010  # HasWorkingDir
              | 0x00000040)  # HasIconLocation
header = struct.pack(
    "<I16sIIQQQIIiHHII",
    0x0000004C,
    b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46",
    LINK_FLAGS,
    0x00000020,
    0, 0, 0,
    0,      # FileSize
    0,      # IconIndex
    1,      # SW_SHOWNORMAL
    0, 0,   # HotKey / Reserved1
    0, 0,   # Reserved2 / Reserved3
)

# ---- LinkInfo ----
vol = struct.pack("<IIII", 0x11, 3, 0, 0x10) + b"\x00"   # 空卷标：size=16+1
lbp = ansi(TARGET)
suffix = b"\x00"
hdr_size = 0x1C
vol_off = hdr_size
lbp_off = vol_off + len(vol)
suffix_off = lbp_off + len(lbp)
info_body = vol + lbp + suffix
link_info = struct.pack(
    "<IIIIIII",
    0x1C + len(info_body),
    hdr_size,
    0x00000001,
    vol_off, lbp_off, 0, suffix_off,
) + info_body

# ---- StringData（规范顺序）----
strings = sdata(REL) + sdata(WORKDIR) + sdata(ICON)

lnk = header + link_info + strings
with open(OUT, "wb") as f:
    f.write(lnk)
print("written:", OUT, len(lnk), "bytes | exists:", os.path.exists(OUT))
