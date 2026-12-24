"""Печёт probe/font.h (ASCII 32..126, 16x32, 1 бит) из GeistMono, лежащего в репозитории (OFL)."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
HERE = Path(__file__).resolve().parent
TTF = HERE.parents[2] / "apps/lib/violet/fonts/faceplate/GeistMono-Regular.ttf"
font = ImageFont.truetype(str(TTF), 26)
rows = []
for c in range(32, 127):
    im = Image.new("L", (16, 32), 0)
    ImageDraw.Draw(im).text((0, 24), chr(c), font=font, fill=255, anchor="ls")
    px = im.load()
    rows.append(",".join(f"0x{sum((px[x, y] > 110) << (15 - x) for x in range(16)):04x}" for y in range(32)))
(HERE / "font.h").write_text("/* Создан make_font.py из GeistMono-Regular.ttf (SIL OFL 1.1). */\n"
    "static const unsigned short font[95][32] = {\n" + "".join("{" + r + "},\n" for r in rows) + "};\n")
