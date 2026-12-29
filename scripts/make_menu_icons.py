#!/usr/bin/env python3
"""The menu icons for the KEY's screens: src/menu_icons.h, 4-bit coverage masks for blitA4.

The art is docs/brand/menu/*.svg. Change it there, then run:
    python3 scripts/make_menu_icons.py
Needs cairosvg and Pillow. With --check it only says whether every icon has its art and its place (CI)."""
import io, os, re, sys

# The order is the order of enum MenuIcon: add at the end.
NAMES = ["bitcoin", "sign", "receive", "wallets", "key", "keyring", "keyshield", "verify", "scan",
         "setup", "forget", "usb", "info", "book", "eye", "qr", "cosigners", "trash",
         "phone", "passkey", "password", "code", "backup", "gear", "bluetooth",
         "browser", "user", "limit", "lock", "battery", "flash", "chip",
         "apps", "shield", "signing", "device", "screen", "sound", "sleep", "timer", "label", "advanced",
         "wifi", "radio", "haptic", "touch", "colours", "dice", "relays", "motion", "game", "nostr", "vault"]
here = os.path.dirname(os.path.abspath(__file__))
art = os.path.join(here, "..", "docs", "brand", "menu")


if "--check" in sys.argv:
    head = open(os.path.join(here, "..", "src", "menu_icons.h")).read()
    enum = re.findall(r"^  MI_([A-Z]+),$", head, re.M)[:-1]
    drawn = sorted(f[:-4] for f in os.listdir(art) if f.endswith(".svg"))
    if enum != [n.upper() for n in NAMES] or drawn != sorted(NAMES):
        sys.exit("menu icons: src/menu_icons.h, docs/brand/menu and NAMES do not agree")
    print("menu icons:", len(NAMES), "in step"); sys.exit(0)

import cairosvg
from PIL import Image


def mask(name, size):
    svg = open(os.path.join(art, name + ".svg")).read().replace("currentColor", "#000")
    png = cairosvg.svg2png(svg.encode(), output_width=size, output_height=size)
    a = Image.open(io.BytesIO(png)).convert("RGBA").getchannel("A")
    rb = (size + 1) // 2
    out = bytearray(rb * size)
    for y in range(size):
        for x in range(size):
            n = (a.getpixel((x, y)) * 15 + 127) // 255
            out[y * rb + x // 2] |= n << 4 if x % 2 == 0 else n
    return out


lines = ["#pragma once",
         "// The menu icons (docs/brand/menu). Made by scripts/make_menu_icons.py: do not edit.",
         "enum MenuIcon : uint8_t { MI_NONE = 0,"]
lines += ["  MI_%s," % n.upper() for n in NAMES]
lines += ["  MI_COUNT,",
          "  MI_EMBER = 0xFF };   // drawn by ebMarkSmall, not a mask"]
for size in (24, 20):
    masks = [mask(n, size) for n in NAMES]
    lines.append("static const uint8_t MENU_ICON_%d[MI_COUNT - 1][%d] PROGMEM = {" % (size, len(masks[0])))
    for n, m in zip(NAMES, masks):
        lines.append("  {  // " + n)
        for i in range(0, len(m), 24):
            lines.append("    " + ",".join("0x%02X" % b for b in m[i:i + 24]) + ",")
        lines.append("  },")
    lines.append("};")
m = mask("verify", 32)   # the big cards of first setup
lines.append("static const uint8_t MENU_ICON_32_VERIFY[%d] PROGMEM = {" % len(m))
for i in range(0, len(m), 24):
    lines.append("    " + ",".join("0x%02X" % b for b in m[i:i + 24]) + ",")
lines.append("};")
open(os.path.join(here, "..", "src", "menu_icons.h"), "w").write("\n".join(lines) + "\n")
print("src/menu_icons.h:", len(NAMES), "icons,", sum(len(NAMES) * s * s // 2 for s in (24, 20)), "bytes")
