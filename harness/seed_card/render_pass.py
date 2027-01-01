#!/usr/bin/env python3
"""The passphrase card (tools/make_passphrase_card.py) filled in by render.py's hand and seen by the
KEY's camera: render_pass.py OUT SEED writes OUT/pass.pgm and OUT/pass.txt. Needs pdftoppm."""
import os, random, subprocess, sys
import cv2, numpy as np
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(here, '../../tools'))
import render, make_passphrase_card as mc
out, seed = sys.argv[1], int(sys.argv[2]); os.makedirs(out, exist_ok=True)
blank = os.path.join(here, 'out/pass_blank'); os.makedirs(os.path.dirname(blank), exist_ok=True)
DPI = 25.4 * render.PX
if not os.path.exists(blank + '.pgm'):
    mc.main(blank + '.pdf'); subprocess.run(['pdftoppm', '-r', str(DPI), '-gray', '-singlefile', blank + '.pdf', blank], check=True)
page = cv2.imread(blank + '.pgm', 0); P = render.PX; X, TOP, M = 40, 297 - 236, 3   # the first card, with 3 mm around it
img = page[(TOP - M) * P:int((TOP + mc.CH + M) * P), (X - M) * P:int((X + mc.CW + M) * P)].copy()
rng = random.Random(seed); words = [rng.choice(render.WL) for _ in range(6)]; words.append(mc.check_word(words))
for i, (bx, by) in enumerate(mc.boxes()):
    w = words[i // 4][:4].upper()
    if i % 4 < len(w): render.letter(img, w[i % 4], int((M + bx + mc.BOX / 2) * P), int((M + by + mc.BOX / 2) * P), int(5.2 * P), rng)
f = render.camera(img, rng); render.pgm(out + '/pass.pgm', f); cv2.imwrite(out + '/pass.png', f)
open(out + '/pass.txt', 'w').write(' '.join(words) + '\n')
