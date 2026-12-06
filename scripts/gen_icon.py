# -*- coding: utf-8 -*-
"""生成 TrafficPro 图标（配色延续界面：深橄榄底 + 青绿强调 + 米白）。

图形：深绿圆角底 + 青绿"汇聚流"光束（三股流量汇入箭头）+ 苔绿小节点，象征流量汇聚分析。
输出：项目根目录 TrafficPro.ico（16/24/32/48/64/128/256 全尺寸）与 TrafficPro.png（预览用）。
"""
from PIL import Image, ImageDraw

S = 1024          # 超采样画布
SS = 4            # 抗锯齿倍率
W = S * SS

BG = (42, 49, 27, 255)        # --bg 深绿
BG_HI = (57, 66, 42, 255)     # --card
LINE = (78, 90, 51, 255)      # --line
ACCENT = (93, 202, 165, 255)  # --accent 青绿
MOSS = (163, 197, 133, 255)   # --ok 苔绿
WHITE = (240, 234, 220, 255)  # --tx 米白

img = Image.new("RGBA", (W, W), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# 深绿圆角底 + 细描边
m = 60 * SS
d.rounded_rectangle([m, m, W - m, W - m], radius=170 * SS, fill=BG, outline=LINE, width=10 * SS)
# 顶部一条青绿细带（呼应界面强调色）
d.rounded_rectangle([m + 70 * SS, m + 60 * SS, W - m - 70 * SS, m + 96 * SS],
                    radius=18 * SS, fill=ACCENT)

# 三股流量线汇聚到右侧箭头（青绿）
cx_r, cy = W - m - 150 * SS, (m + W - m) // 2
ys = [int(W * 0.36), W // 2, int(W * 0.64)]
x_start = m + 110 * SS
width = 26 * SS
for y in ys:
    d.line([(x_start, y), (cx_r - 90 * SS, cy)], fill=ACCENT, width=width, joint="curve")
    # 每股起点一个苔绿节点
    r = 22 * SS
    d.ellipse([x_start - r, y - r, x_start + r, y + r], fill=MOSS)
# 箭头
ax, ah = 120 * SS, 150 * SS
d.polygon([(cx_r - ah * 0.4, cy - ah), (cx_r + ah * 0.9, cy), (cx_r - ah * 0.4, cy + ah)],
          fill=ACCENT)

# 左上小字区块：三条白色短横（模拟数据行）
tx = m + 100 * SS
ty0 = m + 150 * SS
for i, w in enumerate((300, 220, 260)):
    y = ty0 + i * 62 * SS
    d.rounded_rectangle([tx, y, tx + w * SS, y + 24 * SS], radius=12 * SS, fill=WHITE)

# 底部状态条：苔绿长条 + 青绿点（呼应"风险/进度"）
by = W - m - 130 * SS
d.rounded_rectangle([m + 100 * SS, by, W - m - 260 * SS, by + 26 * SS], radius=13 * SS, fill=MOSS)
r = 20 * SS
d.ellipse([W - m - 220 * SS - r, by + 13 * SS - r, W - m - 220 * SS + r, by + 13 * SS + r], fill=ACCENT)

# 缩回标准尺寸并导出
img = img.resize((S, S), Image.LANCZOS)
ico_path = r"C:/Users/wo/Desktop/项目/TrafficPro-R/TrafficPro.ico"
png_path = r"C:/Users/wo/Desktop/项目/TrafficPro-R/TrafficPro.png"
img.save(ico_path, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
img.resize((256, 256), Image.LANCZOS).save(png_path)
print("图标已生成:", ico_path, "与", png_path)
