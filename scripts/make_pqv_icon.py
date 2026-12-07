#!/usr/bin/env python3
"""The quantum vault's symbol for the KEY's screens: src/pqv_icon.h, a 4-bit coverage mask for blitA4.

The art is the app's own (favilla-ios scripts/make_btc_icons.py, "BtcVault": a B in a shield with an
atom's orbits), copied as scripts/pqv_icon.svg. Change the art there and copy it here, then run:
    python3 scripts/make_pqv_icon.py
Needs cairosvg and Pillow."""
import io, os
import cairosvg
from PIL import Image

SIZE = 56   # px: the vault cards draw it above the label, centred
here = os.path.dirname(os.path.abspath(__file__))
png = cairosvg.svg2png(url=os.path.join(here, "pqv_icon.svg"), output_width=SIZE, output_height=SIZE)
a = Image.open(io.BytesIO(png)).convert("RGBA").getchannel("A")
rb = (SIZE + 1) // 2
out = bytearray(rb * SIZE)
for y in range(SIZE):
    for x in range(SIZE):
        n = (a.getpixel((x, y)) * 15 + 127) // 255
        out[y * rb + x // 2] |= n << 4 if x % 2 == 0 else n
lines = ["#pragma once", "// The quantum vault's symbol (the app's BtcVault art). Made by scripts/make_pqv_icon.py: do not edit.",
         f"#define PQV_ICON_W {SIZE}", f"#define PQV_ICON_H {SIZE}", f"#define PQV_ICON_RB {rb}",
         "static const uint8_t PQV_ICON_A4[] PROGMEM = {"]
for i in range(0, len(out), 16):
    lines.append("  " + ",".join("0x%02X" % b for b in out[i:i + 16]) + ",")
lines.append("};")
open(os.path.join(here, "..", "src", "pqv_icon.h"), "w").write("\n".join(lines) + "\n")
print("src/pqv_icon.h:", SIZE, "px,", len(out), "bytes")
